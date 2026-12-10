package oidcauth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/remote-tunnel/remote-tunnel/internal/management"
)

const clientID = "remote-tunnel"

// issuer is a fake OpenID Connect provider: discovery, JWKS and token signing.
type issuer struct {
	t      *testing.T
	server *httptest.Server

	mu   sync.Mutex
	keys map[string]*ecdsa.PrivateKey // by key id, all published
	kid  string                       // the key new tokens are signed with
	down bool                         // discovery fails
}

func newIssuer(t *testing.T) *issuer {
	t.Helper()
	is := &issuer{t: t, keys: map[string]*ecdsa.PrivateKey{}}
	is.rotate("key-1")
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		is.mu.Lock()
		down := is.down
		is.mu.Unlock()
		if down {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                is.server.URL,
			"authorization_endpoint":                is.server.URL + "/auth",
			"token_endpoint":                        is.server.URL + "/token",
			"jwks_uri":                              is.server.URL + "/keys",
			"id_token_signing_alg_values_supported": []string{"ES256"},
		})
	})
	mux.HandleFunc("GET /keys", func(w http.ResponseWriter, r *http.Request) {
		is.mu.Lock()
		defer is.mu.Unlock()
		var set jose.JSONWebKeySet
		for kid, key := range is.keys {
			set.Keys = append(set.Keys, jose.JSONWebKey{Key: &key.PublicKey, KeyID: kid, Algorithm: "ES256", Use: "sig"})
		}
		_ = json.NewEncoder(w).Encode(set)
	})
	is.server = httptest.NewServer(mux)
	t.Cleanup(is.server.Close)
	return is
}

// rotate publishes a new key and signs new tokens with it.
func (is *issuer) rotate(kid string) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		is.t.Fatal(err)
	}
	is.mu.Lock()
	defer is.mu.Unlock()
	is.keys[kid], is.kid = key, kid
}

func (is *issuer) setDown(down bool) {
	is.mu.Lock()
	defer is.mu.Unlock()
	is.down = down
}

// token signs claims, on top of valid defaults for the issuer and client.
func (is *issuer) token(claims map[string]any) string {
	is.t.Helper()
	all := map[string]any{
		"iss":            is.server.URL,
		"aud":            clientID,
		"sub":            "user-1",
		"iat":            time.Now().Unix(),
		"exp":            time.Now().Add(time.Hour).Unix(),
		"email":          "alice@example.com",
		"email_verified": true,
	}
	for k, v := range claims {
		if v == nil {
			delete(all, k)
		} else {
			all[k] = v
		}
	}
	is.mu.Lock()
	key, kid := is.keys[is.kid], is.kid
	is.mu.Unlock()
	return sign(is.t, key, kid, all)
}

func sign(t *testing.T, key *ecdsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: key, KeyID: kid}}, (&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(claims)
	object, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	jwt, err := object.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return jwt
}

func quietLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// newAuthenticator returns an Authenticator for is that has reached it.
func newAuthenticator(t *testing.T, is *issuer, change func(*Config)) *Authenticator {
	t.Helper()
	cfg := Config{IssuerURL: is.server.URL, ClientID: clientID, GroupsClaim: "groups", Logger: quietLogger()}
	if change != nil {
		change(&cfg)
	}
	a, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	return a
}

func authenticate(a management.Authenticator, token string) (management.UserInfo, error) {
	req := httptest.NewRequest(http.MethodGet, "/tunnels", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	return a.Authenticate(req)
}

func TestAcceptsValidTokens(t *testing.T) {
	is := newIssuer(t)
	a := newAuthenticator(t, is, nil)

	user, err := authenticate(a, is.token(map[string]any{"groups": []string{"dev", "ml"}}))
	if err != nil || user.Name != "alice@example.com" || !slices.Equal(user.Groups, []string{"dev", "ml"}) {
		t.Fatalf("got %+v, %v", user, err)
	}
	// A single group may come as a string.
	if user, err := authenticate(a, is.token(map[string]any{"groups": "dev"})); err != nil || !slices.Equal(user.Groups, []string{"dev"}) {
		t.Errorf("string groups claim: %+v, %v", user, err)
	}
	// Another claim can name the user, without the email checks.
	b := newAuthenticator(t, is, func(c *Config) { c.UsernameClaim = "preferred_username" })
	if user, err := authenticate(b, is.token(map[string]any{"preferred_username": "alice", "email_verified": false})); err != nil || user.Name != "alice" {
		t.Errorf("preferred_username: %+v, %v", user, err)
	}
}

func TestRefusesBadTokens(t *testing.T) {
	is := newIssuer(t)
	a := newAuthenticator(t, is, func(c *Config) { c.RequiredGroups = []string{"dev"} })
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	for name, token := range map[string]string{
		"expired":                is.token(map[string]any{"exp": time.Now().Add(-time.Minute).Unix(), "groups": "dev"}),
		"wrong audience":         is.token(map[string]any{"aud": "someone-else", "groups": "dev"}),
		"unknown signing key":    sign(t, other, "key-1", map[string]any{"iss": is.server.URL, "aud": clientID, "exp": time.Now().Add(time.Hour).Unix(), "email": "a@example.com", "email_verified": true, "groups": "dev"}),
		"email not verified":     is.token(map[string]any{"email_verified": false, "groups": "dev"}),
		"email_verified missing": is.token(map[string]any{"email_verified": nil, "groups": "dev"}),
		"no user name":           is.token(map[string]any{"email": nil, "groups": "dev"}),
		"reserved user name":     is.token(map[string]any{"email": "system:serviceaccount:remote-tunnel:alice-dev-agent", "groups": "dev"}),
		"reserved group":         is.token(map[string]any{"groups": []string{"dev", "system:masters"}}),
		"not in required group":  is.token(map[string]any{"groups": []string{"ops"}}),
		"no groups":              is.token(nil),
		"groups not strings":     is.token(map[string]any{"groups": []int{1}}),
	} {
		t.Run(name, func(t *testing.T) {
			if user, err := authenticate(a, token); !errors.Is(err, management.ErrInvalidCredentials) {
				t.Errorf("got %+v, %v; want invalid credentials", user, err)
			}
		})
	}
}

func TestLeavesOtherTokensToTheNextAuthenticator(t *testing.T) {
	is := newIssuer(t)
	a := newAuthenticator(t, is, nil)
	chain := management.Authenticators{a, management.StaticTokens{"alice-static-token": {Name: "alice"}}}

	if user, err := authenticate(chain, "alice-static-token"); err != nil || user.Name != "alice" {
		t.Errorf("static token through the chain: %+v, %v", user, err)
	}
	// A JWT of another issuer, such as a ServiceAccount token, is not verified here.
	foreign := sign(t, is.keys["key-1"], "key-1", map[string]any{"iss": "https://kubernetes.default.svc", "sub": "system:serviceaccount:dev:agent"})
	if _, err := authenticate(a, foreign); !errors.Is(err, management.ErrInvalidCredentials) {
		t.Errorf("foreign JWT: %v", err)
	}
	// The chain stops at a refused token of the issuer, so it reaches no one else.
	next := &countingAuthenticator{}
	if _, err := authenticate(management.Authenticators{a, next}, is.token(map[string]any{"aud": "someone-else"})); !errors.Is(err, management.ErrInvalidCredentials) || next.calls != 0 {
		t.Errorf("refused token: %v, passed on %d times", err, next.calls)
	}
	if _, err := authenticate(management.Authenticators{a, next}, foreign); !errors.Is(err, management.ErrInvalidCredentials) || next.calls != 1 {
		t.Errorf("foreign JWT: %v, passed on %d times", err, next.calls)
	}
	for _, junk := range []string{"a.b", "a.!!!.c", "a." + "e30" + ".c"} {
		if _, err := authenticate(a, junk); !errors.Is(err, management.ErrInvalidCredentials) {
			t.Errorf("%q: %v", junk, err)
		}
	}
}

type countingAuthenticator struct{ calls int }

func (c *countingAuthenticator) Authenticate(*http.Request) (management.UserInfo, error) {
	c.calls++
	return management.UserInfo{}, management.ErrInvalidCredentials
}

func TestFollowsKeyRotation(t *testing.T) {
	is := newIssuer(t)
	a := newAuthenticator(t, is, nil)
	if _, err := authenticate(a, is.token(nil)); err != nil {
		t.Fatal(err)
	}
	is.rotate("key-2")
	if user, err := authenticate(a, is.token(nil)); err != nil || user.Name != "alice@example.com" {
		t.Errorf("token signed with the new key: %+v, %v", user, err)
	}
}

func TestWaitsForAnUnreachableProvider(t *testing.T) {
	is := newIssuer(t)
	is.setDown(true)
	a, err := New(Config{IssuerURL: is.server.URL, ClientID: clientID, Logger: quietLogger()})
	if err != nil {
		t.Fatal(err)
	}
	token := is.token(nil)
	// Before the provider answers, its tokens cannot be checked: an internal error, not
	// a credential error that would send the user to sign in again.
	if _, err := authenticate(a, token); err == nil || errors.Is(err, management.ErrInvalidCredentials) {
		t.Fatalf("before discovery: %v", err)
	}
	// Other tokens are still left to the next authenticator.
	if _, err := authenticate(a, "static"); !errors.Is(err, management.ErrInvalidCredentials) {
		t.Errorf("static token before discovery: %v", err)
	}

	done := make(chan error, 1)
	go func() { done <- a.Run(context.Background()) }()
	time.Sleep(50 * time.Millisecond)
	is.setDown(false)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not reach the provider once it came back")
	}
	if _, err := authenticate(a, token); err != nil {
		t.Errorf("after discovery: %v", err)
	}

	// Run gives up when its context ends.
	is.setDown(true)
	b, _ := New(Config{IssuerURL: is.server.URL, ClientID: clientID, Logger: quietLogger()})
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := b.Run(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Run with an ended context = %v", err)
	}
}

func TestNewChecksItsConfiguration(t *testing.T) {
	for name, cfg := range map[string]Config{
		"no issuer":                     {ClientID: clientID},
		"issuer not a URL":              {IssuerURL: "dex.example.com", ClientID: clientID},
		"no client":                     {IssuerURL: "https://dex.example.com"},
		"required groups without claim": {IssuerURL: "https://dex.example.com", ClientID: clientID, RequiredGroups: []string{"dev"}},
	} {
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	a, err := New(Config{IssuerURL: "https://dex.example.com", ClientID: clientID})
	if err != nil || a.cfg.UsernameClaim != "email" {
		t.Errorf("defaults: %v, %v", a, err)
	}
}
