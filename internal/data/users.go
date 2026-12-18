package data

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"time"

	"github.com/lib/pq"
	"github.com/mdombrov-33/greenlight/internal/validator"
	"golang.org/x/crypto/bcrypt"
)

var ErrDuplicateEmail = errors.New("duplicate email")

// User represents the public account details. Password and Version are deliberately
// excluded from JSON responses; neither the plaintext nor the hash should be exposed.
type User struct {
	ID        int64     `json:"id"`
	CreatedAt time.Time `json:"created_at"`
	Name      string    `json:"name"`
	Email     string    `json:"email"`
	Password  password  `json:"-"`
	Activated bool      `json:"activated"`
	Version   int       `json:"-"`
}

type password struct {
	plaintext *string
	hash      []byte
}

// Set creates a salted bcrypt hash. The plaintext is retained only in memory so it
// can be validated; it is never written to the database.
func (p *password) Set(plaintext string) error {
	hash, err := bcrypt.GenerateFromPassword([]byte(plaintext), 12)
	if err != nil {
		return err
	}
	p.plaintext, p.hash = &plaintext, hash
	return nil
}

func (p *password) Matches(plaintext string) (bool, error) {
	err := bcrypt.CompareHashAndPassword(p.hash, []byte(plaintext))
	if errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
		return false, nil
	}
	return err == nil, err
}

func ValidateEmail(v *validator.Validator, email string) {
	v.Check(email != "", "email", "must be provided")
	v.Check(validator.Matches(email, validator.EmailRX), "email", "must be a valid email address")
}

func ValidatePasswordPlaintext(v *validator.Validator, password string) {
	v.Check(password != "", "password", "must be provided")
	v.Check(len(password) >= 8, "password", "must be at least 8 bytes long")
	v.Check(len(password) <= 72, "password", "must not be more than 72 bytes long")
}

func ValidateUser(v *validator.Validator, user *User) {
	v.Check(user.Name != "", "name", "must be provided")
	v.Check(len(user.Name) <= 500, "name", "must not be more than 500 bytes long")
	ValidateEmail(v, user.Email)
	if user.Password.plaintext != nil {
		ValidatePasswordPlaintext(v, *user.Password.plaintext)
	}
	if user.Password.hash == nil {
		panic("missing password hash for user")
	}
}

type UserModel struct{ DB *sql.DB }

// duplicateEmail checks the PostgreSQL error code and constraint instead of relying
// on the driver's human-readable error message.
func duplicateEmail(err error) bool {
	var pqErr *pq.Error
	return errors.As(err, &pqErr) && pqErr.Code == "23505" && pqErr.Constraint == "users_email_key"
}

func (m UserModel) Insert(user *User) error {
	const query = `INSERT INTO users (name, email, password_hash, activated)
		VALUES ($1, $2, $3, $4) RETURNING id, created_at, version`
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	err := m.DB.QueryRowContext(ctx, query, user.Name, user.Email, user.Password.hash, user.Activated).
		Scan(&user.ID, &user.CreatedAt, &user.Version)
	if duplicateEmail(err) {
		return ErrDuplicateEmail
	}
	return err
}

// Register commits the account, default read permission, and activation token as
// one unit. A failure cannot leave a partially registered account behind.
func (m UserModel) Register(user *User) (*Token, error) {
	token, err := generateToken(0, 3*24*time.Hour, ScopeActivation)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	tx, err := m.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	err = tx.QueryRowContext(ctx, `INSERT INTO users (name, email, password_hash, activated) VALUES ($1,$2,$3,$4) RETURNING id, created_at, version`, user.Name, user.Email, user.Password.hash, user.Activated).Scan(&user.ID, &user.CreatedAt, &user.Version)
	if duplicateEmail(err) {
		return nil, ErrDuplicateEmail
	}
	if err != nil {
		return nil, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO users_permissions (user_id, permission_id) SELECT $1, id FROM permissions WHERE code = 'movies:read'`, user.ID)
	if err != nil {
		return nil, err
	}
	token.UserID = user.ID
	_, err = tx.ExecContext(ctx, `INSERT INTO tokens (hash, user_id, expiry, scope) VALUES ($1,$2,$3,$4)`, token.Hash, token.UserID, token.Expiry, token.Scope)
	if err != nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	return token, nil
}

// ConsumeToken locks the user and atomically updates the account and removes all
// tokens of that scope. This prevents two requests from using a token concurrently.
func (m UserModel) ConsumeToken(scope, plaintext, newPassword string) error {
	var hash []byte
	if scope == ScopePasswordReset {
		var p password
		if err := p.Set(newPassword); err != nil {
			return err
		}
		hash = p.hash
	} else if scope != ScopeActivation {
		return errors.New("unsupported token scope")
	}
	tokenHash := sha256.Sum256([]byte(plaintext))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tx, err := m.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var userID int64
	err = tx.QueryRowContext(ctx, `SELECT u.id FROM users u JOIN tokens t ON t.user_id=u.id WHERE t.hash=$1 AND t.scope=$2 AND t.expiry > NOW() FOR UPDATE OF u`, tokenHash[:], scope).Scan(&userID)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrRecordNotFound
	}
	if err != nil {
		return err
	}
	// Recheck the token after acquiring the user lock: another transaction may
	// have consumed it while this transaction was waiting for that lock.
	result, err := tx.ExecContext(ctx, `DELETE FROM tokens WHERE hash=$1 AND scope=$2 AND expiry > NOW()`, tokenHash[:], scope)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count == 0 {
		return ErrRecordNotFound
	}
	if scope == ScopeActivation {
		_, err = tx.ExecContext(ctx, `UPDATE users SET activated=true, version=version+1 WHERE id=$1`, userID)
	} else {
		_, err = tx.ExecContext(ctx, `UPDATE users SET password_hash=$1, version=version+1 WHERE id=$2`, hash, userID)
	}
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM tokens WHERE user_id=$1 AND (scope=$2 OR ($2=$3 AND scope=$4))`, userID, scope, ScopePasswordReset, ScopeAuthentication)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (m UserModel) GetByEmail(email string) (*User, error) {
	const query = `SELECT id, created_at, name, email, password_hash, activated, version
		FROM users WHERE email = $1`
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var user User
	err := m.DB.QueryRowContext(ctx, query, email).Scan(&user.ID, &user.CreatedAt, &user.Name,
		&user.Email, &user.Password.hash, &user.Activated, &user.Version)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrRecordNotFound
	}
	if err != nil {
		return nil, err
	}
	return &user, nil
}

// GetForToken checks the hash, expiry and scope together, so a token issued for
// one purpose cannot be used to authenticate or reset a password for another.
func (m UserModel) GetForToken(scope, plaintext string) (*User, error) {
	hash := sha256.Sum256([]byte(plaintext))
	const query = `SELECT u.id, u.created_at, u.name, u.email, u.password_hash, u.activated, u.version
		FROM users u JOIN tokens t ON t.user_id = u.id
		WHERE t.hash = $1 AND t.scope = $2 AND t.expiry > $3`
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var user User
	err := m.DB.QueryRowContext(ctx, query, hash[:], scope, time.Now()).Scan(&user.ID, &user.CreatedAt, &user.Name, &user.Email, &user.Password.hash, &user.Activated, &user.Version)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrRecordNotFound
	}
	if err != nil {
		return nil, err
	}
	return &user, nil
}

// Update uses the version column for optimistic concurrency control, just as the
// movie model does. A stale version cannot silently overwrite a newer change.
func (m UserModel) Update(user *User) error {
	const query = `UPDATE users SET name = $1, email = $2, password_hash = $3,
		activated = $4, version = version + 1 WHERE id = $5 AND version = $6 RETURNING version`
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	err := m.DB.QueryRowContext(ctx, query, user.Name, user.Email, user.Password.hash,
		user.Activated, user.ID, user.Version).Scan(&user.Version)
	switch {
	case duplicateEmail(err):
		return ErrDuplicateEmail
	case errors.Is(err, sql.ErrNoRows):
		return ErrEditConflict
	default:
		return err
	}
}
