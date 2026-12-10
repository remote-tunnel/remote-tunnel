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

// ErrRefused is returned, wrapped, by an Authenticator that recognized the credentials
// as its own and refused them, e.g. an expired ID token of its issuer. It is an
// ErrInvalidCredentials that also ends an Authenticators chain, so the credentials are
// not passed to the next authenticator (and to whatever service it asks).
var ErrRefused = fmt.Errorf("%w: refused", ErrInvalidCredentials)

// AuthenticatedGroup is the group of every authenticated user, added by the server.
// Names and groups starting with "system:" are Kubernetes' own: only the TokenReview
// authenticator returns them, and the users file and OIDC refuse them, so no one can
// pose as a ServiceAccount (a tunnel's host identity) or claim such a group.
const AuthenticatedGroup = "system:authenticated"

// UserInfo is who an authenticator found behind a request.
type UserInfo struct {
	// Name identifies the user, e.g. the owner of the tunnels they create.
	Name string
	// Groups are the groups the user is in, as the authenticator names them.
	Groups []string
}

// ReservedPrefix starts the user names and groups of Kubernetes itself.
const ReservedPrefix = "system:"

// ReservedName returns the first of a user name and groups that starts with
// ReservedPrefix, or "" if none does. Authenticators fed by sources outside the
// cluster's control refuse such users.
func ReservedName(name string, groups []string) string {
	for _, n := range append([]string{name}, groups...) {
		if strings.HasPrefix(n, ReservedPrefix) {
			return n
		}
	}
	return ""
}

// Authenticator identifies the user behind a management request.
type Authenticator interface {
	// Authenticate returns the user, or ErrInvalidCredentials.
	Authenticate(r *http.Request) (UserInfo, error)
}

// Authenticators tries each authenticator in turn and returns the first user found.
// Credentials that none of them accepts yield ErrInvalidCredentials; any other error
// stops the search and is returned.
type Authenticators []Authenticator

func (chain Authenticators) Authenticate(r *http.Request) (UserInfo, error) {
	for _, authenticator := range chain {
		user, err := authenticator.Authenticate(r)
		if err == nil {
			return user, nil
		}
		if !errors.Is(err, ErrInvalidCredentials) || errors.Is(err, ErrRefused) {
			return UserInfo{}, err
		}
	}
	return UserInfo{}, ErrInvalidCredentials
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
// map of token to user.
type StaticTokens map[string]UserInfo

func (s StaticTokens) Authenticate(r *http.Request) (UserInfo, error) {
	presented, ok := BearerToken(r)
	if !ok {
		return UserInfo{}, ErrInvalidCredentials
	}
	// Compare against every entry in constant time so the response time does not
	// reveal how much of a token matched.
	var user UserInfo
	matched := false
	for candidate, info := range s {
		if subtle.ConstantTimeCompare([]byte(candidate), []byte(presented)) == 1 {
			user, matched = info, true
		}
	}
	if !matched {
		return UserInfo{}, ErrInvalidCredentials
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
