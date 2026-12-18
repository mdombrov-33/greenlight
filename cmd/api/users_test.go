package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mdombrov-33/greenlight/internal/jsonlog"
)

func TestRegisterUserRejectsInvalidInput(t *testing.T) {
	app := &application{logger: jsonlog.New(io.Discard, jsonlog.LevelInfo)}
	tests := []struct {
		body string
		want int
	}{
		{`{`, http.StatusBadRequest},
		{`{"name":"","email":"invalid","password":"short"}`, http.StatusUnprocessableEntity},
		{`{"name":"Alice","email":"alice@example.com","password":"` + strings.Repeat("a", 73) + `"}`, http.StatusUnprocessableEntity},
	}
	for _, tt := range tests {
		t.Run(tt.body, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/v1/users", strings.NewReader(tt.body))
			w := httptest.NewRecorder()
			app.registerUserHandler(w, r)
			if w.Code != tt.want {
				t.Fatalf("status = %d, want %d; body: %s", w.Code, tt.want, w.Body.String())
			}
		})
	}
}
