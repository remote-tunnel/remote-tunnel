package management

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/remote-tunnel/remote-tunnel/internal/relay"
	"github.com/remote-tunnel/remote-tunnel/internal/token"
)

// ErrInvalidCredentials is returned by an Authenticator for missing or wrong credentials.
var ErrInvalidCredentials = errors.New("management: invalid credentials")

// Authenticator identifies the user behind a management request.
type Authenticator interface {
	// Authenticate returns the user name, or ErrInvalidCredentials.
	Authenticate(r *http.Request) (user string, err error)
}

// Authenticators tries each authenticator in turn and returns the first user found.
// Credentials that none of them accepts yield ErrInvalidCredentials; any other error
// stops the search and is returned.
type Authenticators []Authenticator

func (chain Authenticators) Authenticate(r *http.Request) (string, error) {
	for _, authenticator := range chain {
		user, err := authenticator.Authenticate(r)
		if err == nil {
			return user, nil
		}
		if !errors.Is(err, ErrInvalidCredentials) {
			return "", err
		}
	}
	return "", ErrInvalidCredentials
}

// BearerToken returns the token of an "Authorization: Bearer <token>" header.
func BearerToken(r *http.Request) (string, bool) {
	scheme, presented, found := strings.Cut(r.Header.Get("Authorization"), " ")
	presented = strings.TrimSpace(presented)
	if !found || !strings.EqualFold(scheme, "bearer") || presented == "" {
		return "", false
	}
	return presented, true
}

// StaticTokens authenticates "Authorization: Bearer <token>" requests against a fixed
// map of token to user name.
type StaticTokens map[string]string

func (s StaticTokens) Authenticate(r *http.Request) (string, error) {
	presented, ok := BearerToken(r)
	if !ok {
		return "", ErrInvalidCredentials
	}
	// Compare against every entry in constant time so the response time does not
	// reveal how much of a token matched.
	user, matched := "", false
	for candidate, name := range s {
		if subtle.ConstantTimeCompare([]byte(candidate), []byte(presented)) == 1 {
			user, matched = name, true
		}
	}
	if !matched {
		return "", ErrInvalidCredentials
	}
	return user, nil
}

// relayAuthorizer admits relay connections that present a tunnel access token issued
// for the tunnel with the required scope.
type relayAuthorizer struct {
	signer *token.Signer
	store  Store
}

// NewRelayAuthorizer returns the relay.Authorizer that goes with this management API:
// hosts and clients must present a tunnel access token obtained from it.
func NewRelayAuthorizer(signer *token.Signer, store Store) relay.Authorizer {
	return relayAuthorizer{signer: signer, store: store}
}

func (a relayAuthorizer) Authorize(r *http.Request, tunnelID string, scope relay.Scope) (string, error) {
	presented, ok := relay.AccessToken(r)
	if !ok {
		return "", relay.ErrUnauthorized
	}
	claims, err := a.signer.Verify(presented)
	if err != nil {
		return "", relay.ErrUnauthorized
	}
	if claims.TunnelID != tunnelID || !claims.HasScope(string(scope)) {
		return "", relay.ErrForbidden
	}
	// A token outlives a deleted tunnel, so check that the tunnel it was issued for is
	// still there, and not a new tunnel that reuses the id.
	tunnel, err := a.store.Get(r.Context(), tunnelID)
	if errors.Is(err, ErrNotFound) {
		return "", relay.ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("looking up tunnel %s: %w", tunnelID, err)
	}
	if tunnel.Instance != claims.Instance {
		return "", relay.ErrNotFound
	}
	return tunnel.Instance, nil
}
