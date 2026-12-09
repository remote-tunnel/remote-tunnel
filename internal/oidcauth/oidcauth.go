// Package oidcauth authenticates management API callers with ID tokens from an OpenID
// Connect provider, so users sign in with their organization's identity instead of a
// token handed out by an administrator.
package oidcauth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"

	"github.com/remote-tunnel/remote-tunnel/internal/management"
)

const (
	// DefaultUsernameClaim names users by their email address.
	DefaultUsernameClaim = "email"

	discoveryTimeout = 10 * time.Second
	minRetryDelay    = time.Second
	maxRetryDelay    = time.Minute
)

// Config configures an Authenticator.
type Config struct {
	// IssuerURL is the provider's issuer. Discovery and keys come from it. Required.
	IssuerURL string
	// ClientID must be in the audience of accepted tokens. Required.
	ClientID string
	// UsernameClaim names the claim that names the user; empty selects
	// DefaultUsernameClaim. With "email", email_verified must be true.
	UsernameClaim string
	// GroupsClaim names the claim with the user's groups, a string or a list of
	// strings. Empty: users have no groups from the provider.
	GroupsClaim string
	// RequiredGroups, if set, admits only users in at least one of them. It needs
	// GroupsClaim.
	RequiredGroups []string
	// HTTPClient reaches the provider, e.g. with a private CA. Nil selects
	// http.DefaultClient.
	HTTPClient *http.Client
	// Logger defaults to slog.Default().
	Logger *slog.Logger

	// now replaces the clock in tests.
	now func() time.Time
}

// Authenticator is a management.Authenticator for ID tokens of one provider. It
// accepts nothing until Run has reached the provider; bearer tokens that are not
// that provider's JWTs are left to the next authenticator.
type Authenticator struct {
	cfg      Config
	log      *slog.Logger
	verifier atomic.Pointer[oidc.IDTokenVerifier]
}

var _ management.Authenticator = (*Authenticator)(nil)

// New checks the configuration and returns an Authenticator. Call Run to reach the
// provider.
func New(cfg Config) (*Authenticator, error) {
	if cfg.IssuerURL == "" {
		return nil, errors.New("oidcauth: an issuer URL is required")
	}
	if !strings.HasPrefix(cfg.IssuerURL, "https://") && !strings.HasPrefix(cfg.IssuerURL, "http://") {
		return nil, fmt.Errorf("oidcauth: the issuer %q is not an http(s) URL", cfg.IssuerURL)
	}
	if cfg.ClientID == "" {
		return nil, errors.New("oidcauth: a client ID is required")
	}
	if cfg.UsernameClaim == "" {
		cfg.UsernameClaim = DefaultUsernameClaim
	}
	if len(cfg.RequiredGroups) > 0 && cfg.GroupsClaim == "" {
		return nil, errors.New("oidcauth: required groups need a groups claim, or no user would be admitted")
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = http.DefaultClient
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	return &Authenticator{cfg: cfg, log: cfg.Logger.With("issuer", cfg.IssuerURL)}, nil
}

// Run reaches the provider, retrying with backoff until it answers or ctx ends, so an
// unreachable provider delays OIDC sign-ins without keeping the server from starting.
func (a *Authenticator) Run(ctx context.Context) error {
	delay := minRetryDelay
	for {
		err := a.discover(ctx)
		if err == nil {
			a.log.Info("OIDC provider reached")
			return nil
		}
		a.log.Warn("cannot reach the OIDC provider; OIDC sign-ins fail until it answers", "err", err, "retry", delay)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
		delay = min(delay*2, maxRetryDelay)
	}
}

func (a *Authenticator) discover(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, discoveryTimeout)
	defer cancel()
	provider, err := oidc.NewProvider(oidc.ClientContext(ctx, a.cfg.HTTPClient), a.cfg.IssuerURL)
	if err != nil {
		return err
	}
	// The verifier checks the signature against the provider's keys (fetched again
	// when a token names a key it has not seen), the algorithms the provider
	// advertises, iss, aud and exp.
	a.verifier.Store(provider.Verifier(&oidc.Config{ClientID: a.cfg.ClientID, Now: a.cfg.now}))
	return nil
}

// Authenticate implements management.Authenticator.
func (a *Authenticator) Authenticate(r *http.Request) (management.UserInfo, error) {
	presented, ok := management.BearerToken(r)
	if !ok || unverifiedIssuer(presented) != a.cfg.IssuerURL {
		// Not this provider's token: perhaps a static or a Kubernetes token.
		return management.UserInfo{}, management.ErrInvalidCredentials
	}
	verifier := a.verifier.Load()
	if verifier == nil {
		return management.UserInfo{}, errors.New("oidcauth: the OIDC provider has not been reached yet")
	}
	idToken, err := verifier.Verify(r.Context(), presented)
	if err != nil {
		return a.refuse("invalid ID token", "err", err)
	}
	var claims map[string]any
	if err := idToken.Claims(&claims); err != nil {
		return a.refuse("unreadable ID token claims", "err", err)
	}
	user, reason := a.userInfo(claims)
	if reason != "" {
		return a.refuse(reason, "sub", idToken.Subject)
	}
	return user, nil
}

// userInfo maps the claims of a verified token to a user, or says why they do not
// name one that may sign in.
func (a *Authenticator) userInfo(claims map[string]any) (management.UserInfo, string) {
	name, _ := claims[a.cfg.UsernameClaim].(string)
	if name == "" {
		return management.UserInfo{}, "no " + a.cfg.UsernameClaim + " claim"
	}
	if a.cfg.UsernameClaim == "email" {
		if verified, _ := claims["email_verified"].(bool); !verified {
			return management.UserInfo{}, "email address not verified"
		}
	}
	var groups []string
	if a.cfg.GroupsClaim != "" {
		var ok bool
		if groups, ok = stringList(claims[a.cfg.GroupsClaim]); !ok {
			return management.UserInfo{}, "the " + a.cfg.GroupsClaim + " claim is not a string or a list of strings"
		}
	}
	if reserved := management.ReservedName(name, groups); reserved != "" {
		return management.UserInfo{}, fmt.Sprintf("%q starts with %q, which is reserved", reserved, management.ReservedPrefix)
	}
	if len(a.cfg.RequiredGroups) > 0 && !slices.ContainsFunc(groups, func(g string) bool { return slices.Contains(a.cfg.RequiredGroups, g) }) {
		return management.UserInfo{}, "not in a required group"
	}
	return management.UserInfo{Name: name, Groups: groups}, ""
}

func (a *Authenticator) refuse(reason string, args ...any) (management.UserInfo, error) {
	a.log.Info("OIDC sign-in refused: "+reason, args...)
	return management.UserInfo{}, fmt.Errorf("%w: %s", management.ErrRefused, reason)
}

// stringList reads a claim that is absent, a string, or a list of strings.
func stringList(claim any) ([]string, bool) {
	switch v := claim.(type) {
	case nil:
		return nil, true
	case string:
		return []string{v}, true
	case []any:
		list := make([]string, 0, len(v))
		for _, item := range v {
			s, ok := item.(string)
			if !ok {
				return nil, false
			}
			list = append(list, s)
		}
		return list, true
	}
	return nil, false
}

// unverifiedIssuer returns the iss claim of a JWT without checking anything, to tell
// this provider's tokens from others before verifying them; "" for anything else.
func unverifiedIssuer(jwt string) string {
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		return ""
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var claims struct {
		Issuer string `json:"iss"`
	}
	if json.Unmarshal(payload, &claims) != nil {
		return ""
	}
	return claims.Issuer
}
