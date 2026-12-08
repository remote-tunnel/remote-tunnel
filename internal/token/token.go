// Package token issues and verifies tunnel access tokens.
//
// A tunnel access token is a JWT signed with HMAC-SHA256. Its claims use the names the
// Dev Tunnels SDKs read when they inspect a token (clusterId, tunnelId, scp, iss, exp),
// so SDK features such as expiry checks work against tokens issued here.
package token

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Access scopes of a tunnel, as defined by the Dev Tunnels contracts.
const (
	ScopeManage      = "manage"
	ScopeManagePorts = "manage:ports"
	ScopeHost        = "host"
	ScopeInspect     = "inspect"
	ScopeConnect     = "connect"
)

// AllScopes lists every scope a token may carry.
var AllScopes = []string{ScopeManage, ScopeManagePorts, ScopeHost, ScopeInspect, ScopeConnect}

// MinKeySize is the smallest signing key accepted, the output size of SHA-256.
const MinKeySize = 32

var (
	// ErrInvalid reports a token that is malformed or carries a bad signature.
	ErrInvalid = errors.New("token: invalid token")
	// ErrExpired reports a correctly signed token that is past its expiry.
	ErrExpired = errors.New("token: token expired")
)

// The only header this package produces or accepts. Comparing the encoded header as a
// whole rules out algorithm substitution, including "none".
var encodedHeader = base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))

// Claims is the payload of a tunnel access token.
type Claims struct {
	ClusterID string `json:"clusterId"`
	TunnelID  string `json:"tunnelId"`
	// Instance identifies one incarnation of the tunnel. A tunnel deleted and created
	// again under the same id gets a new instance, which keeps tokens issued for the
	// old one from opening the new one. Not read by the Dev Tunnels SDKs.
	Instance string `json:"vstInstance"`
	// Scopes is a space-separated list, like the OAuth "scp" claim.
	Scopes   string `json:"scp"`
	Issuer   string `json:"iss"`
	IssuedAt int64  `json:"iat"`
	Expiry   int64  `json:"exp"`
}

// HasScope reports whether the token grants scope.
func (c *Claims) HasScope(scope string) bool {
	return slices.Contains(strings.Fields(c.Scopes), scope)
}

// HasAnyScope reports whether the token grants at least one of scopes.
func (c *Claims) HasAnyScope(scopes ...string) bool {
	return slices.ContainsFunc(scopes, c.HasScope)
}

// Signer issues and verifies tokens with one symmetric key.
type Signer struct {
	key    []byte
	issuer string
	now    func() time.Time
}

// NewSigner returns a Signer. The key must be at least MinKeySize bytes.
func NewSigner(key []byte, issuer string) (*Signer, error) {
	if len(key) < MinKeySize {
		return nil, fmt.Errorf("token: signing key must be at least %d bytes, got %d", MinKeySize, len(key))
	}
	return &Signer{key: slices.Clone(key), issuer: issuer, now: time.Now}, nil
}

// Issue returns a token for one instance of a tunnel that grants scopes and expires
// after ttl.
func (s *Signer) Issue(clusterID, tunnelID, instance string, scopes []string, ttl time.Duration) (string, error) {
	if tunnelID == "" || instance == "" || len(scopes) == 0 || ttl <= 0 {
		return "", errors.New("token: a tunnel id, an instance, at least one scope and a positive ttl are required")
	}
	for _, scope := range scopes {
		if !slices.Contains(AllScopes, scope) {
			return "", fmt.Errorf("token: unknown scope %q", scope)
		}
	}
	now := s.now()
	payload, err := json.Marshal(Claims{
		ClusterID: clusterID,
		TunnelID:  tunnelID,
		Instance:  instance,
		Scopes:    strings.Join(scopes, " "),
		Issuer:    s.issuer,
		IssuedAt:  now.Unix(),
		Expiry:    now.Add(ttl).Unix(),
	})
	if err != nil {
		return "", err
	}
	signingInput := encodedHeader + "." + base64.RawURLEncoding.EncodeToString(payload)
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(s.sign(signingInput)), nil
}

// Verify checks the signature, issuer and expiry of a token and returns its claims.
func (s *Signer) Verify(token string) (*Claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] != encodedHeader {
		return nil, ErrInvalid
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || !hmac.Equal(signature, s.sign(parts[0]+"."+parts[1])) {
		return nil, ErrInvalid
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, ErrInvalid
	}
	var claims Claims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, ErrInvalid
	}
	if claims.Issuer != s.issuer || claims.TunnelID == "" || claims.Instance == "" {
		return nil, ErrInvalid
	}
	if s.now().Unix() >= claims.Expiry {
		return nil, ErrExpired
	}
	return &claims, nil
}

func (s *Signer) sign(input string) []byte {
	mac := hmac.New(sha256.New, s.key)
	mac.Write([]byte(input))
	return mac.Sum(nil)
}
