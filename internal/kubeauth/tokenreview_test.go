package kubeauth

import (
	"errors"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	authenticationv1 "k8s.io/api/authentication/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/remote-tunnel/remote-tunnel/internal/management"
)

const (
	audience = "remote-tunnel"
	goodJWT  = "aaa.bbb.ccc"
	agentSA  = "system:serviceaccount:dev:agent"
)

var agentGroups = []string{"system:serviceaccounts", "system:serviceaccounts:dev", "system:authenticated"}

// fakeAPIServer answers TokenReviews: goodJWT is valid for the audiences in validFor,
// any other token is refused.
func fakeAPIServer(validFor []string, calls *int, failure error) *fake.Clientset {
	clientset := fake.NewClientset()
	clientset.PrependReactor("create", "tokenreviews", func(action k8stesting.Action) (bool, runtime.Object, error) {
		*calls++
		if failure != nil {
			return true, nil, failure
		}
		review := action.(k8stesting.CreateAction).GetObject().(*authenticationv1.TokenReview)
		if review.Spec.Token == goodJWT {
			var granted []string
			for _, requested := range review.Spec.Audiences {
				for _, valid := range validFor {
					if requested == valid {
						granted = append(granted, requested)
					}
				}
			}
			if len(granted) > 0 {
				review.Status = authenticationv1.TokenReviewStatus{
					Authenticated: true,
					User:          authenticationv1.UserInfo{Username: agentSA, Groups: agentGroups},
					Audiences:     granted,
				}
			}
		}
		return true, review, nil
	})
	return clientset
}

func authenticate(t *testing.T, a *TokenReview, header string) (string, error) {
	t.Helper()
	req := httptest.NewRequest("GET", "/tunnels", nil)
	if header != "" {
		req.Header.Set("Authorization", header)
	}
	user, err := a.Authenticate(req)
	return user.Name, err
}

func TestAcceptsTokensForTheAudience(t *testing.T) {
	calls := 0
	a, err := NewTokenReview(fakeAPIServer([]string{audience}, &calls, nil).AuthenticationV1().TokenReviews(), audience)
	if err != nil {
		t.Fatal(err)
	}
	user, err := authenticate(t, a, "Bearer "+goodJWT)
	if err != nil || user != agentSA {
		t.Fatalf("Authenticate = %q, %v", user, err)
	}
	// The second use within the cache lifetime does not ask the API server again.
	if user, err := authenticate(t, a, "Bearer "+goodJWT); err != nil || user != agentSA || calls != 1 {
		t.Fatalf("cached Authenticate = %q, %v after %d reviews", user, err, calls)
	}
	// After it expires, the API server is asked again.
	a.now = func() time.Time { return time.Now().Add(2 * defaultCacheTTL) }
	if _, err := authenticate(t, a, "Bearer "+goodJWT); err != nil || calls != 2 {
		t.Fatalf("Authenticate after expiry: %v after %d reviews", err, calls)
	}
}

func TestRefusesOtherTokens(t *testing.T) {
	calls := 0
	// The token is valid, but only for the API server's own audience.
	a, _ := NewTokenReview(fakeAPIServer([]string{"https://kubernetes.default.svc"}, &calls, nil).AuthenticationV1().TokenReviews(), audience)
	cases := map[string]string{
		"wrong audience":         "Bearer " + goodJWT,
		"unknown token":          "Bearer xxx.yyy.zzz",
		"not a JWT":              "Bearer static-token-1234567890",
		"no header":              "",
		"tunnel token scheme":    "tunnel " + goodJWT,
		"bearer without a token": "Bearer ",
	}
	for name, header := range cases {
		if user, err := authenticate(t, a, header); !errors.Is(err, management.ErrInvalidCredentials) {
			t.Errorf("%s: Authenticate = %q, %v", name, user, err)
		}
	}
	// Only the two JWTs reached the API server, and refusals were not cached.
	if calls != 2 {
		t.Errorf("token reviews sent = %d, want 2", calls)
	}
	if _, err := authenticate(t, a, "Bearer xxx.yyy.zzz"); err == nil || calls != 3 {
		t.Errorf("a refused token must be reviewed again: %v after %d reviews", err, calls)
	}
}

func TestAPIServerErrorsAreNotCredentialErrors(t *testing.T) {
	calls := 0
	a, _ := NewTokenReview(fakeAPIServer([]string{audience}, &calls, errors.New("connection refused")).AuthenticationV1().TokenReviews(), audience)
	_, err := authenticate(t, a, "Bearer "+goodJWT)
	if err == nil || errors.Is(err, management.ErrInvalidCredentials) {
		t.Fatalf("an unreachable API server must surface as an internal error, got %v", err)
	}
}

func TestChainWithStaticTokens(t *testing.T) {
	calls := 0
	review, _ := NewTokenReview(fakeAPIServer([]string{audience}, &calls, nil).AuthenticationV1().TokenReviews(), audience)
	chain := management.Authenticators{management.StaticTokens{"alice-static-token": {Name: "alice"}}, review}
	req := httptest.NewRequest("GET", "/", nil)

	req.Header.Set("Authorization", "Bearer alice-static-token")
	if user, err := chain.Authenticate(req); err != nil || user.Name != "alice" {
		t.Errorf("static token: %q, %v", user, err)
	}
	req.Header.Set("Authorization", "Bearer "+goodJWT)
	if user, err := chain.Authenticate(req); err != nil || user.Name != agentSA || !slices.Equal(user.Groups, agentGroups) {
		t.Errorf("service account token: %q, %v", user, err)
	}
	req.Header.Set("Authorization", "Bearer nobody")
	if _, err := chain.Authenticate(req); !errors.Is(err, management.ErrInvalidCredentials) {
		t.Errorf("unknown token: %v", err)
	}
	if calls != 1 {
		t.Errorf("token reviews sent = %d, want 1 (static and non-JWT tokens stay local)", calls)
	}
}

func TestCacheStaysBounded(t *testing.T) {
	a, _ := NewTokenReview(fake.NewClientset().AuthenticationV1().TokenReviews(), audience)
	for i := range maxCacheEntries + 5 {
		var key [32]byte
		key[0], key[1], key[2] = byte(i), byte(i>>8), byte(i>>16)
		a.remember(key, management.UserInfo{Name: "u"})
	}
	if len(a.cache) > maxCacheEntries {
		t.Errorf("cache grew to %d entries", len(a.cache))
	}
	if _, err := NewTokenReview(nil, ""); err == nil {
		t.Error("NewTokenReview must require an audience")
	}
}
