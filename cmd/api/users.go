package main

import (
	"errors"
	"net/http"

	"github.com/mdombrov-33/greenlight/internal/data"
	"github.com/mdombrov-33/greenlight/internal/validator"
)

func (app *application) registerUserHandler(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Name     string `json:"name"`
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := app.readJSON(w, r, &input); err != nil {
		app.badRequestResponse(w, r, err)
		return
	}

	// Check the length before hashing: bcrypt rejects inputs longer than 72 bytes.
	v := validator.New()
	data.ValidatePasswordPlaintext(v, input.Password)
	if !v.Valid() {
		data.ValidateEmail(v, input.Email)
		v.Check(input.Name != "", "name", "must be provided")
		v.Check(len(input.Name) <= 500, "name", "must not be more than 500 bytes long")
		app.failedValidationResponse(w, r, v.Errors)
		return
	}
	user := &data.User{Name: input.Name, Email: input.Email, Activated: false}
	if err := user.Password.Set(input.Password); err != nil {
		app.serverErrorResponse(w, r, err)
		return
	}
	if data.ValidateUser(v, user); !v.Valid() {
		app.failedValidationResponse(w, r, v.Errors)
		return
	}
	token, err := app.models.Users.Register(user)
	if err != nil {
		if errors.Is(err, data.ErrDuplicateEmail) {
			v.AddError("email", "a user with this email address already exists")
			app.failedValidationResponse(w, r, v.Errors)
		} else {
			app.serverErrorResponse(w, r, err)
		}
		return
	}
	app.background(func() {
		if err := app.mailer.Send(user.Email, "user_welcome", map[string]string{"Name": user.Name, "Token": token.Plaintext}); err != nil {
			app.logger.PrintError(err, nil)
		}
	})
	if err := app.writeJSON(w, http.StatusCreated, envelope{"user": user}, nil); err != nil {
		app.serverErrorResponse(w, r, err)
	}
}

func (app *application) activateUserHandler(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Token string `json:"token"`
	}
	if err := app.readJSON(w, r, &input); err != nil {
		app.badRequestResponse(w, r, err)
		return
	}
	v := validator.New()
	data.ValidateTokenPlaintext(v, input.Token)
	if !v.Valid() {
		app.failedValidationResponse(w, r, v.Errors)
		return
	}
	err := app.models.Users.ConsumeToken(data.ScopeActivation, input.Token, "")
	if errors.Is(err, data.ErrRecordNotFound) {
		v.AddError("token", "invalid or expired activation token")
		app.failedValidationResponse(w, r, v.Errors)
		return
	}
	if err != nil {
		app.serverErrorResponse(w, r, err)
		return
	}
	if err := app.writeJSON(w, http.StatusOK, envelope{"message": "your user account was successfully activated"}, nil); err != nil {
		app.serverErrorResponse(w, r, err)
	}
}

func (app *application) updateUserPasswordHandler(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Token    string `json:"token"`
		Password string `json:"password"`
	}
	if err := app.readJSON(w, r, &input); err != nil {
		app.badRequestResponse(w, r, err)
		return
	}
	v := validator.New()
	data.ValidateTokenPlaintext(v, input.Token)
	data.ValidatePasswordPlaintext(v, input.Password)
	if !v.Valid() {
		app.failedValidationResponse(w, r, v.Errors)
		return
	}
	err := app.models.Users.ConsumeToken(data.ScopePasswordReset, input.Token, input.Password)
	if errors.Is(err, data.ErrRecordNotFound) {
		v.AddError("token", "invalid or expired password reset token")
		app.failedValidationResponse(w, r, v.Errors)
		return
	}
	if err != nil {
		app.serverErrorResponse(w, r, err)
		return
	}
	if err := app.writeJSON(w, http.StatusOK, envelope{"message": "your password was successfully reset"}, nil); err != nil {
		app.serverErrorResponse(w, r, err)
	}
}
