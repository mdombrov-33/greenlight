package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/mdombrov-33/greenlight/internal/jsonlog"
)

func TestCORSPreflightAndAuthentication(t *testing.T) {
	app := &application{logger: jsonlog.New(io.Discard, jsonlog.LevelInfo)}
	app.config.cors.trustedOrigins = []string{"https://trusted.example"}
	handler := app.routes()
	r := httptest.NewRequest(http.MethodOptions, "/v1/movies", nil)
	r.Header.Set("Origin", "https://trusted.example")
	r.Header.Set("Access-Control-Request-Method", "POST")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != http.StatusOK || w.Header().Get("Access-Control-Allow-Origin") != "https://trusted.example" {
		t.Fatalf("trusted preflight: status %d, headers %v", w.Code, w.Header())
	}
	r = httptest.NewRequest(http.MethodGet, "/v1/movies", nil)
	r.Header.Set("Origin", "https://untrusted.example")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized || w.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("untrusted request: status %d, headers %v", w.Code, w.Header())
	}
	r = httptest.NewRequest(http.MethodGet, "/v1/movies", nil)
	r.Header.Set("Authorization", "Bearer short")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized || w.Header().Get("WWW-Authenticate") != "Bearer" {
		t.Fatalf("invalid token: status %d, headers %v", w.Code, w.Header())
	}
}
