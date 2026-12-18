package data

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestPasswordAndUserJSON(t *testing.T) {
	user := &User{Name: "Alice", Email: "alice@example.com", Version: 3}
	if err := user.Password.Set("a secure password"); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		password string
		want     bool
	}{{"a secure password", true}, {"another password", false}} {
		got, err := user.Password.Matches(tt.password)
		if err != nil || got != tt.want {
			t.Fatalf("Matches(%q) = %v, %v; want %v", tt.password, got, err, tt.want)
		}
	}
	encoded, err := json.Marshal(user)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "password") || strings.Contains(string(encoded), "version") {
		t.Fatalf("sensitive fields appeared in JSON: %s", encoded)
	}
}
