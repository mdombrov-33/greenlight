package main

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"net/textproto"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/mdombrov-33/greenlight/internal/data"
	"github.com/mdombrov-33/greenlight/internal/jsonlog"
	"github.com/mdombrov-33/greenlight/internal/mailer"
)

// This test uses an explicitly supplied disposable database with migrations
// already applied. The fake SMTP server captures tokens without an email service.
func TestAccountAndMovieWorkflow(t *testing.T) {
	dsn := os.Getenv("GREENLIGHT_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("set GREENLIGHT_TEST_DB_DSN to a migrated disposable database")
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	emails := make(chan string, 4)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				p := textproto.NewConn(conn)
				p.PrintfLine("220 localhost test SMTP")
				for {
					line, err := p.ReadLine()
					if err != nil {
						return
					}
					switch {
					case strings.HasPrefix(line, "EHLO"), strings.HasPrefix(line, "HELO"):
						p.PrintfLine("250 localhost")
					case strings.HasPrefix(line, "MAIL"), strings.HasPrefix(line, "RCPT"):
						p.PrintfLine("250 OK")
					case line == "DATA":
						p.PrintfLine("354 send message")
						body, err := io.ReadAll(p.DotReader())
						if err != nil {
							return
						}
						emails <- string(body)
						p.PrintfLine("250 queued")
					case line == "QUIT":
						p.PrintfLine("221 bye")
						return
					default:
						p.PrintfLine("250 OK")
					}
				}
			}()
		}
	}()
	port := listener.Addr().(*net.TCPAddr).Port
	app := &application{logger: jsonlog.New(io.Discard, jsonlog.LevelInfo), models: data.NewModels(db), mailer: mailer.Mailer{Host: "127.0.0.1", Port: port, Sender: "greenlight@example.com"}}
	handler := app.routes()
	email := fmt.Sprintf("integration-%d@example.com", time.Now().UnixNano())
	defer db.Exec(`DELETE FROM users WHERE email=$1`, email)
	request := func(method, path, body, token string, want int) map[string]json.RawMessage {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.RemoteAddr = "127.0.0.1:1234"
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s: status %d, want %d: %s", method, path, w.Code, want, w.Body.String())
		}
		var result map[string]json.RawMessage
		if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	getMailToken := func() string {
		t.Helper()
		select {
		case message := <-emails:
			token := regexp.MustCompile(`\b[A-Z2-7]{26}\b`).FindString(message)
			if token == "" {
				t.Fatalf("token missing from email: %s", message)
			}
			return token
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for email")
			return ""
		}
	}
	request("POST", "/v1/users", fmt.Sprintf(`{"name":"Alice","email":%q,"password":"correct horse"}`, email), "", 201)
	request("POST", "/v1/users", fmt.Sprintf(`{"name":"Alice","email":%q,"password":"correct horse"}`, strings.ToUpper(email)), "", 422)
	activation := getMailToken()
	request("GET", "/v1/movies", "", activation, 401)
	request("POST", "/v1/tokens/authentication", fmt.Sprintf(`{"email":%q,"password":"wrong password"}`, email), "", 401)
	login := func(password string) string {
		t.Helper()
		response := request("POST", "/v1/tokens/authentication", fmt.Sprintf(`{"email":%q,"password":%q}`, email, password), "", 201)
		var token struct {
			Token string `json:"token"`
		}
		if err := json.Unmarshal(response["authentication_token"], &token); err != nil {
			t.Fatal(err)
		}
		return token.Token
	}
	token := login("correct horse")
	request("PUT", "/v1/users/activated", fmt.Sprintf(`{"token":%q}`, token), "", 422)
	request("GET", "/v1/movies", "", token, 403)
	request("PUT", "/v1/users/activated", fmt.Sprintf(`{"token":%q}`, activation), "", 200)
	request("PUT", "/v1/users/activated", fmt.Sprintf(`{"token":%q}`, activation), "", 422)
	request("GET", "/v1/movies", "", token, 200)
	movie := `{"title":"Moana","year":2016,"runtime":"107 mins","genres":["animation"]}`
	request("POST", "/v1/movies", movie, token, 403)
	_, err = db.Exec(`INSERT INTO users_permissions (user_id, permission_id) SELECT u.id,p.id FROM users u CROSS JOIN permissions p WHERE u.email=$1 AND p.code='movies:write'`, email)
	if err != nil {
		t.Fatal(err)
	}
	created := request("POST", "/v1/movies", movie, token, 201)
	var saved struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(created["movie"], &saved); err != nil {
		t.Fatal(err)
	}
	defer db.Exec(`DELETE FROM movies WHERE id=$1`, saved.ID)
	request("GET", fmt.Sprintf("/v1/movies/%d", saved.ID), "", token, 200)
	request("PATCH", fmt.Sprintf("/v1/movies/%d", saved.ID), `{"title":"Moana Updated"}`, token, 200)
	request("GET", "/v1/movies?title=Updated&sort=-year&page=1&page_size=10", "", token, 200)
	expiring := login("correct horse")
	hash := sha256.Sum256([]byte(expiring))
	if _, err := db.Exec(`UPDATE tokens SET expiry=NOW()-INTERVAL '1 minute' WHERE hash=$1`, hash[:]); err != nil {
		t.Fatal(err)
	}
	request("GET", "/v1/movies", "", expiring, 401)
	request("POST", "/v1/tokens/password-reset", fmt.Sprintf(`{"email":%q}`, email), "", 202)
	reset := getMailToken()
	request("PUT", "/v1/users/password", fmt.Sprintf(`{"token":%q,"password":"new password"}`, reset), "", 200)
	request("PUT", "/v1/users/password", fmt.Sprintf(`{"token":%q,"password":"new password"}`, reset), "", 422)
	request("GET", "/v1/movies", "", token, 401)
	newToken := login("new password")
	request("GET", "/v1/movies", "", newToken, 200)
	request("DELETE", fmt.Sprintf("/v1/movies/%d", saved.ID), "", newToken, 200)
	request("GET", fmt.Sprintf("/v1/movies/%d", saved.ID), "", newToken, 404)
	app.wg.Wait()
}
