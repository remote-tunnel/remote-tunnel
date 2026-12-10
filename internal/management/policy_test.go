package management

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"k8s.io/apimachinery/pkg/labels"

	"github.com/remote-tunnel/remote-tunnel/internal/token"
)

const (
	carol = "Bearer carol-secret-token"
	dave  = "Bearer dave-secret-token"
)

// newPolicyFixture serves the API with policies over these tunnels: alice-dev (alice,
// label team=ml), alice-web (alice) and erin-dev (erin, served by the ServiceAccount
// erin-agent). carol is in the group ml, dave in ops.
func newPolicyFixture(t *testing.T, restrictCreate bool, policies ...Policy) *fixture {
	t.Helper()
	signer, err := token.NewSigner(bytes.Repeat([]byte{3}, token.MinKeySize), "test")
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, store: NewMemoryStore(), signer: signer}
	for _, tunnel := range []Tunnel{
		{ID: "alice-dev", Instance: "i1", Owner: "alice", ObjectLabels: map[string]string{"team": "ml"}},
		{ID: "alice-web", Instance: "i2", Owner: "alice"},
		{ID: "erin-dev", Instance: "i3", Owner: "erin", HostIdentity: "system:serviceaccount:ns:erin-agent"},
	} {
		if _, err := f.store.Create(context.Background(), tunnel); err != nil {
			t.Fatal(err)
		}
	}
	api, err := New(Config{
		Authenticator: StaticTokens{
			"alice-secret-token":   {Name: "alice"},
			"bob-secret-token":     {Name: "bob"},
			"carol-secret-token":   {Name: "carol", Groups: []string{"ml"}},
			"dave-secret-token":    {Name: "dave", Groups: []string{"ops"}},
			"erin-agent-sa-token1": {Name: "system:serviceaccount:ns:erin-agent"},
		},
		Store:          f.store,
		Signer:         signer,
		RelayURL:       "wss://relay.test/",
		Policies:       StaticPolicies(policies),
		RestrictCreate: restrictCreate,
		Logger:         slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	f.server = httptest.NewServer(api.Handler())
	t.Cleanup(f.server.Close)
	return f
}

// listed returns the ids of the tunnels a user's listing shows, with the tokens issued.
func (f *fixture) listed(auth, scopes string) map[string][]string {
	f.t.Helper()
	path := "/tunnels" + query
	if scopes != "" {
		path += "&tokenScopes=" + scopes
	}
	body := f.expect(http.StatusOK, http.MethodGet, path, auth, nil, nil)
	out := map[string][]string{}
	for _, region := range body["value"].([]any) {
		for _, item := range region.(map[string]any)["value"].([]any) {
			tunnel := item.(map[string]any)
			var issued []string
			if tokens, ok := tunnel["accessTokens"].(map[string]any); ok {
				for scope := range tokens {
					issued = append(issued, scope)
				}
			}
			slices.Sort(issued)
			out[tunnel["tunnelId"].(string)] = issued
		}
	}
	return out
}

func mustSelector(t *testing.T, s string) labels.Selector {
	t.Helper()
	selector, err := labels.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return selector
}

func TestPolicyMatching(t *testing.T) {
	tunnel := Tunnel{ID: "alice-dev", Owner: "alice", ObjectLabels: map[string]string{"team": "ml"}}
	for name, tc := range map[string]struct {
		selector *TunnelSelector
		want     bool
	}{
		"every tunnel":         {nil, true},
		"empty selector":       {&TunnelSelector{}, true},
		"by name":              {&TunnelSelector{Names: []string{"other", "alice-dev"}}, true},
		"by another name":      {&TunnelSelector{Names: []string{"other"}}, false},
		"by owner":             {&TunnelSelector{Owners: []string{"alice"}}, true},
		"by another owner":     {&TunnelSelector{Owners: []string{"bob"}}, false},
		"by label":             {&TunnelSelector{Labels: mustSelector(t, "team=ml")}, true},
		"by another label":     {&TunnelSelector{Labels: mustSelector(t, "team=ops")}, false},
		"all conditions":       {&TunnelSelector{Names: []string{"alice-dev"}, Owners: []string{"alice"}, Labels: mustSelector(t, "team in (ml, ops)")}, true},
		"one condition missed": {&TunnelSelector{Names: []string{"alice-dev"}, Owners: []string{"bob"}, Labels: mustSelector(t, "team=ml")}, false},
	} {
		p := Policy{Tunnels: tc.selector}
		if got := p.selects(tunnel); got != tc.want {
			t.Errorf("%s: selects = %v, want %v", name, got, tc.want)
		}
	}

	for granted, want := range map[Permission][]Permission{
		PermissionGet:     {PermissionGet},
		PermissionConnect: {PermissionGet, PermissionConnect},
		PermissionUpdate:  {PermissionGet, PermissionUpdate},
		PermissionDelete:  {PermissionGet, PermissionDelete},
		PermissionCreate:  {PermissionCreate},
	} {
		p := Policy{Permissions: []Permission{granted}}
		for _, perm := range Permissions {
			if got := p.allows(perm); got != slices.Contains(want, perm) {
				t.Errorf("a policy granting %s allows %s: %v", granted, perm, got)
			}
		}
	}

	p := Policy{Users: []string{"bob"}, Groups: []string{"ml"}}
	for _, tc := range []struct {
		user   string
		groups []string
		want   bool
	}{{"bob", nil, true}, {"carol", []string{"dev", "ml"}, true}, {"dave", []string{"ops"}, false}, {"ml", nil, false}} {
		if got := p.appliesTo(tc.user, tc.groups); got != tc.want {
			t.Errorf("appliesTo(%s, %v) = %v", tc.user, tc.groups, got)
		}
	}
}

func TestPolicyConnectOnOneTunnel(t *testing.T) {
	f := newPolicyFixture(t, false, Policy{
		Name: "share-alice-dev", Users: []string{"bob"},
		Tunnels:     &TunnelSelector{Names: []string{"alice-dev"}},
		Permissions: []Permission{PermissionConnect},
	})
	body := f.expect(http.StatusOK, http.MethodGet, "/tunnels/alice-dev"+query+"&tokenScopes=connect,inspect", bob, nil, nil)
	tokens := body["accessTokens"].(map[string]any)
	if _, ok := tokens["connect"]; !ok {
		t.Errorf("no connect token: %v", body)
	}
	// An inspect token reads the tunnel and nothing more.
	inspect := "tunnel " + tokens["inspect"].(string)
	f.expect(http.StatusOK, http.MethodGet, "/tunnels/alice-dev"+query, inspect, nil, nil)
	f.expect(http.StatusOK, http.MethodGet, "/tunnels/alice-dev/ports"+query, inspect, nil, nil)
	f.expect(http.StatusForbidden, http.MethodPut, "/tunnels/alice-dev"+query, inspect, nil, map[string]any{"name": "x"})
	for _, scope := range []string{"manage", "manage:ports", "host"} {
		f.expect(http.StatusForbidden, http.MethodGet, "/tunnels/alice-dev"+query+"&tokenScopes="+scope, bob, nil, nil)
	}
	f.expect(http.StatusForbidden, http.MethodPut, "/tunnels/alice-dev"+query, bob, nil, map[string]any{"name": "taken over"})
	f.expect(http.StatusForbidden, http.MethodDelete, "/tunnels/alice-dev"+query, bob, nil, nil)
	f.expect(http.StatusForbidden, http.MethodPut, "/tunnels/alice-dev/ports/8080"+query, bob, nil, map[string]any{"portNumber": 8080})
	// Other tunnels stay hidden, in lists too.
	f.expect(http.StatusNotFound, http.MethodGet, "/tunnels/alice-web"+query, bob, nil, nil)
	if got := f.listed(bob, "connect"); len(got) != 1 || !slices.Equal(got["alice-dev"], []string{"connect"}) {
		t.Errorf("bob's list = %v", got)
	}
	// The owner is unaffected.
	if got := f.listed(alice, ""); len(got) != 2 {
		t.Errorf("alice's list = %v", got)
	}
}

func TestPolicyByGroupAndLabel(t *testing.T) {
	f := newPolicyFixture(t, false,
		Policy{
			Name: "ml-team", Groups: []string{"ml"},
			Tunnels:     &TunnelSelector{Labels: mustSelector(t, "team=ml")},
			Permissions: []Permission{PermissionUpdate},
		},
		Policy{
			Name: "ops", Groups: []string{"ops"},
			Tunnels:     &TunnelSelector{Owners: []string{"alice"}},
			Permissions: []Permission{PermissionUpdate, PermissionDelete},
		},
	)
	// carol may change alice-dev and its ports, but not delete it: no manage token.
	f.expect(http.StatusOK, http.MethodPut, "/tunnels/alice-dev"+query, carol, nil, map[string]any{"name": "renamed by carol"})
	f.expect(http.StatusCreated, http.MethodPut, "/tunnels/alice-dev/ports/8080"+query, carol, nil, map[string]any{"portNumber": 8080})
	f.expect(http.StatusOK, http.MethodGet, "/tunnels/alice-dev"+query+"&tokenScopes=manage:ports", carol, nil, nil)
	f.expect(http.StatusForbidden, http.MethodGet, "/tunnels/alice-dev"+query+"&tokenScopes=manage", carol, nil, nil)
	f.expect(http.StatusForbidden, http.MethodDelete, "/tunnels/alice-dev"+query, carol, nil, nil)
	f.expect(http.StatusNotFound, http.MethodGet, "/tunnels/alice-web"+query, carol, nil, nil)
	if got := f.listed(carol, ""); len(got) != 1 || !mapHas(got, "alice-dev") {
		t.Errorf("carol's list = %v", got)
	}

	// dave may change and delete every tunnel of alice's, so he gets manage tokens.
	f.expect(http.StatusOK, http.MethodGet, "/tunnels/alice-web"+query+"&tokenScopes=manage", dave, nil, nil)
	f.expect(http.StatusNoContent, http.MethodDelete, "/tunnels/alice-web"+query, dave, nil, nil)
	f.expect(http.StatusNotFound, http.MethodGet, "/tunnels/erin-dev"+query, dave, nil, nil)
	if got := f.listed(dave, ""); len(got) != 1 {
		t.Errorf("dave's list = %v", got)
	}
}

func TestPolicyCannotGrantHosting(t *testing.T) {
	f := newPolicyFixture(t, false, Policy{
		Name: "everything", Users: []string{"bob"},
		Permissions: []Permission{PermissionGet, PermissionConnect, PermissionUpdate, PermissionDelete},
	})
	f.expect(http.StatusForbidden, http.MethodGet, "/tunnels/erin-dev"+query+"&tokenScopes=host", bob, nil, nil)
	f.expect(http.StatusForbidden, http.MethodPut, "/tunnels/erin-dev/endpoints/bob-host"+query, bob, nil,
		map[string]any{"hostId": "bob-host", "connectionMode": ConnectionModeTunnelRelay})
	// The host identity keeps its own access, and nothing more.
	erin := "Bearer erin-agent-sa-token1"
	f.expect(http.StatusOK, http.MethodGet, "/tunnels/erin-dev"+query+"&tokenScopes=host", erin, nil, nil)
	f.expect(http.StatusNotFound, http.MethodGet, "/tunnels/alice-dev"+query, erin, nil, nil)
	// bob sees every tunnel, and gets only the tokens his permissions cover.
	got := f.listed(bob, "connect,host")
	if len(got) != 3 || !slices.Equal(got["erin-dev"], []string{"connect"}) {
		t.Errorf("bob's list = %v", got)
	}
}

func TestPolicyCreate(t *testing.T) {
	create := func(f *fixture, auth, id string) int {
		return f.call(http.MethodPut, "/tunnels/"+id+query, auth, createOnly, map[string]any{}).status
	}
	// By default every user may create tunnels.
	open := newPolicyFixture(t, false)
	if status := create(open, bob, "bob-dev"); status != http.StatusCreated {
		t.Errorf("default create: %d", status)
	}
	// Restricted, only a policy allows it.
	restricted := newPolicyFixture(t, true, Policy{Name: "ml-create", Groups: []string{"ml"}, Permissions: []Permission{PermissionCreate}})
	if status := create(restricted, bob, "bob-dev"); status != http.StatusForbidden {
		t.Errorf("restricted create without a policy: %d", status)
	}
	if status := create(restricted, carol, "carol-dev"); status != http.StatusCreated {
		t.Errorf("restricted create with a policy: %d", status)
	}
	// Owners keep managing what they have.
	restricted.expect(http.StatusOK, http.MethodPut, "/tunnels/alice-dev"+query, alice, nil, map[string]any{"name": "still mine"})
}

func mapHas[V any](m map[string]V, key string) bool {
	_, ok := m[key]
	return ok
}
