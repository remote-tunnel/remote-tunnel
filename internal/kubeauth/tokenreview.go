// Package kubeauth authenticates management API callers with Kubernetes tokens, so that
// an agent in a pod can use its projected ServiceAccount token instead of a long-lived
// secret. The API server checks each token through the TokenReview API.
package kubeauth

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	authenticationv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	authenticationclient "k8s.io/client-go/kubernetes/typed/authentication/v1"

	"github.com/remote-tunnel/remote-tunnel/internal/management"
)

const (
	defaultCacheTTL = time.Minute
	maxCacheEntries = 10_000
	reviewTimeout   = 10 * time.Second
)

// TokenReview is a management.Authenticator that accepts bearer tokens the Kubernetes
// API server vouches for. Only tokens issued for Audience are accepted, so a pod's
// default API token, or a token meant for another service, is refused.
type TokenReview struct {
	reviews  authenticationclient.TokenReviewInterface
	audience string
	ttl      time.Duration
	now      func() time.Time

	mu    sync.Mutex
	cache map[[sha256.Size]byte]cacheEntry
}

type cacheEntry struct {
	user    management.UserInfo
	expires time.Time
}

var _ management.Authenticator = (*TokenReview)(nil)

// NewTokenReview returns a TokenReview authenticator. The server's ServiceAccount needs
// permission to create tokenreviews, for example through the system:auth-delegator
// ClusterRole.
func NewTokenReview(reviews authenticationclient.TokenReviewInterface, audience string) (*TokenReview, error) {
	if audience == "" {
		return nil, errors.New("kubeauth: an audience is required")
	}
	return &TokenReview{
		reviews:  reviews,
		audience: audience,
		ttl:      defaultCacheTTL,
		now:      time.Now,
		cache:    make(map[[sha256.Size]byte]cacheEntry),
	}, nil
}

// Authenticate implements management.Authenticator. Accepted tokens are remembered for
// a minute to spare the API server; refused ones are not, so a token that becomes valid
// is accepted at once.
func (a *TokenReview) Authenticate(r *http.Request) (management.UserInfo, error) {
	presented, ok := management.BearerToken(r)
	// Kubernetes tokens are JWTs. Anything else, such as a static token another
	// authenticator did not recognize, is not sent to the API server.
	if !ok || strings.Count(presented, ".") != 2 {
		return management.UserInfo{}, management.ErrInvalidCredentials
	}
	key := sha256.Sum256([]byte(presented))
	if user, ok := a.cached(key); ok {
		return user, nil
	}

	ctx, cancel := context.WithTimeout(r.Context(), reviewTimeout)
	defer cancel()
	review, err := a.reviews.Create(ctx, &authenticationv1.TokenReview{
		Spec: authenticationv1.TokenReviewSpec{Token: presented, Audiences: []string{a.audience}},
	}, metav1.CreateOptions{})
	if err != nil {
		return management.UserInfo{}, fmt.Errorf("kubeauth: reviewing a token: %w", err)
	}
	status := review.Status
	// The API server returns the requested audiences the token is valid for; check it
	// too, in case an authenticator behind it ignores audiences.
	if !status.Authenticated || status.User.Username == "" || !slices.Contains(status.Audiences, a.audience) {
		return management.UserInfo{}, management.ErrInvalidCredentials
	}
	user := management.UserInfo{Name: status.User.Username, Groups: status.User.Groups}
	a.remember(key, user)
	return user, nil
}

func (a *TokenReview) cached(key [sha256.Size]byte) (management.UserInfo, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	entry, ok := a.cache[key]
	if !ok || a.now().After(entry.expires) {
		return management.UserInfo{}, false
	}
	return entry.user, true
}

func (a *TokenReview) remember(key [sha256.Size]byte, user management.UserInfo) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	if len(a.cache) >= maxCacheEntries {
		for k, entry := range a.cache {
			if now.After(entry.expires) {
				delete(a.cache, k)
			}
		}
		if len(a.cache) >= maxCacheEntries {
			// Still full of live entries: start over rather than grow without bound.
			clear(a.cache)
		}
	}
	a.cache[key] = cacheEntry{user: user, expires: now.Add(a.ttl)}
}
