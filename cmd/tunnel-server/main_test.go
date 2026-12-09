package main

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/remote-tunnel/remote-tunnel/internal/management"
)

func TestLoadUsers(t *testing.T) {
	write := func(content string) string {
		path := filepath.Join(t.TempDir(), "users.json")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	users, err := loadUsers(write(`{"users": [
		{"name": "alice", "token": "alice-secret-token", "groups": ["dev"]},
		{"name": "bob", "token": "bob-secret-token-1"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if alice := users["alice-secret-token"]; alice.Name != "alice" || !slices.Equal(alice.Groups, []string{"dev"}) {
		t.Errorf("alice = %+v", alice)
	}
	if bob := users["bob-secret-token-1"]; bob.Name != "bob" || bob.Groups != nil {
		t.Errorf("bob = %+v", bob)
	}

	for name, content := range map[string]string{
		"no users":       `{"users": []}`,
		"no name":        `{"users": [{"token": "alice-secret-token"}]}`,
		"short token":    `{"users": [{"name": "alice", "token": "short"}]}`,
		"reserved name":  `{"users": [{"name": "system:serviceaccount:dev:agent", "token": "alice-secret-token"}]}`,
		"reserved group": `{"users": [{"name": "alice", "token": "alice-secret-token", "groups": ["system:masters"]}]}`,
		"duplicate":      `{"users": [{"name": "a", "token": "alice-secret-token"}, {"name": "b", "token": "alice-secret-token"}]}`,
	} {
		if _, err := loadUsers(write(content)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestOIDCFlags(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	if a, settings, err := (oidcFlags{scopes: defaultOIDCScopes}).setup(logger); a != nil || settings != nil || err != nil {
		t.Errorf("without an issuer: %v, %v, %v", a, settings, err)
	}

	flags := oidcFlags{issuerURL: "https://dex.example.com", clientID: "remote-tunnel", usernameClaim: "email", scopes: " openid, email ,,offline_access"}
	a, settings, err := flags.setup(logger)
	if err != nil || a == nil {
		t.Fatalf("setup: %v, %v", a, err)
	}
	if settings.Issuer != flags.issuerURL || settings.ClientID != "remote-tunnel" || !slices.Equal(settings.Scopes, []string{"openid", "email", "offline_access"}) {
		t.Errorf("settings = %+v", settings)
	}

	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*oidcFlags){
		"client without issuer":   func(f *oidcFlags) { f.issuerURL = "" },
		"no client":               func(f *oidcFlags) { f.clientID = "" },
		"no openid scope":         func(f *oidcFlags) { f.scopes = "email" },
		"required groups only":    func(f *oidcFlags) { f.requiredGroups = "dev" },
		"missing CA file":         func(f *oidcFlags) { f.caFile = filepath.Join(t.TempDir(), "missing.pem") },
		"CA file without any PEM": func(f *oidcFlags) { f.caFile = ca },
	} {
		f := flags
		change(&f)
		if _, _, err := f.setup(logger); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := management.ReservedName("alice", []string{"dev"}); err != "" {
		t.Errorf("ReservedName of an ordinary user = %q", err)
	}
	if !strings.HasPrefix(management.ReservedName("alice", []string{"dev", "system:masters"}), "system:") {
		t.Error("ReservedName missed a system: group")
	}
}
