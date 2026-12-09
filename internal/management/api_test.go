package management

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/remote-tunnel/remote-tunnel/internal/relay"
	"github.com/remote-tunnel/remote-tunnel/internal/token"
)

const (
	alice = "Bearer alice-secret-token"
	bob   = "Bearer bob-secret-token"
	query = "?api-version=" + APIVersion
)

type fixture struct {
	t       *testing.T
	store   *MemoryStore
	signer  *token.Signer
	server  *httptest.Server
	deleted []string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	signer, err := token.NewSigner(bytes.Repeat([]byte{3}, token.MinKeySize), "test")
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, store: NewMemoryStore(), signer: signer}
	api, err := New(Config{
		Authenticator:   StaticTokens{"alice-secret-token": {Name: "alice"}, "bob-secret-token": {Name: "bob"}},
		Store:           f.store,
		Signer:          signer,
		RelayURL:        "wss://relay.test/",
		OnTunnelDeleted: func(id, _ string) { f.deleted = append(f.deleted, id) },
		Logger:          slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	f.server = httptest.NewServer(api.Handler())
	t.Cleanup(f.server.Close)
	return f
}

type response struct {
	status int
	body   map[string]any
}

// call sends a request and decodes the JSON response body, if there is one.
func (f *fixture) call(method, path, auth string, headers map[string]string, body any) response {
	f.t.Helper()
	var reader io.Reader
	switch typed := body.(type) {
	case nil:
	case string:
		reader = strings.NewReader(typed)
	default:
		encoded, err := json.Marshal(body)
		if err != nil {
			f.t.Fatal(err)
		}
		reader = bytes.NewReader(encoded)
	}
	req, err := http.NewRequest(method, f.server.URL+path, reader)
	if err != nil {
		f.t.Fatal(err)
	}
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		f.t.Fatal(err)
	}
	out := response{status: resp.StatusCode}
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &out.body); err != nil {
			f.t.Fatalf("%s %s: response is not a JSON object: %q", method, path, raw)
		}
	}
	return out
}

func (f *fixture) expect(want int, method, path, auth string, headers map[string]string, body any) map[string]any {
	f.t.Helper()
	got := f.call(method, path, auth, headers, body)
	if got.status != want {
		f.t.Fatalf("%s %s: status %d, want %d (body %v)", method, path, got.status, want, got.body)
	}
	return got.body
}

var createOnly = map[string]string{"If-None-Match": "*"}
var updateOnly = map[string]string{"If-Match": "*"}

// createTunnel creates a tunnel as alice and returns the tunnel access tokens asked for.
func (f *fixture) createTunnel(id string, scopes ...string) map[string]string {
	f.t.Helper()
	path := "/tunnels/" + id + query
	if len(scopes) > 0 {
		path += "&tokenScopes=" + strings.Join(scopes, ",")
	}
	body := f.expect(http.StatusCreated, http.MethodPut, path, alice, createOnly, map[string]any{"name": id})
	tokens := map[string]string{}
	issued, _ := body["accessTokens"].(map[string]any)
	for scope, value := range issued {
		tokens[scope] = "tunnel " + value.(string)
	}
	if len(tokens) != len(scopes) {
		f.t.Fatalf("got tokens for %v, want %v", issued, scopes)
	}
	return tokens
}

func TestTunnelLifecycle(t *testing.T) {
	f := newFixture(t)

	created := f.expect(http.StatusCreated, http.MethodPut, "/tunnels/happy-pond-1234567"+query+"&tokenScopes=host,connect", alice, createOnly,
		map[string]any{"tunnelId": "happy-pond-1234567", "name": "demo", "description": "a demo", "labels": []string{"x"}, "ports": []map[string]any{{"portNumber": 8080, "protocol": "http"}}})
	if created["clusterId"] != DefaultClusterID || created["tunnelId"] != "happy-pond-1234567" || created["name"] != "demo" {
		t.Errorf("created tunnel = %v", created)
	}
	if ports, _ := created["ports"].([]any); len(ports) != 1 || ports[0].(map[string]any)["portNumber"] != float64(8080) {
		t.Errorf("created ports = %v", created["ports"])
	}
	// Each requested scope comes back as its own token, valid for this tunnel only.
	issued := created["accessTokens"].(map[string]any)
	for _, scope := range []string{token.ScopeHost, token.ScopeConnect} {
		claims, err := f.signer.Verify(issued[scope].(string))
		if err != nil || claims.TunnelID != "happy-pond-1234567" || claims.Scopes != scope || claims.ClusterID != DefaultClusterID {
			t.Errorf("token for %s: claims=%+v err=%v", scope, claims, err)
		}
	}

	// The SDK creates with If-None-Match and retries with another id on 409.
	f.expect(http.StatusConflict, http.MethodPut, "/tunnels/happy-pond-1234567"+query, alice, createOnly, map[string]any{})
	f.expect(http.StatusConflict, http.MethodPut, "/tunnels/happy-pond-1234567"+query, bob, createOnly, map[string]any{})

	plain := f.expect(http.StatusOK, http.MethodGet, "/tunnels/happy-pond-1234567"+query, alice, nil, nil)
	if _, hasPorts := plain["ports"]; hasPorts || plain["accessTokens"] != nil {
		t.Errorf("a plain GET must not include ports or tokens: %v", plain)
	}
	withPorts := f.expect(http.StatusOK, http.MethodGet, "/tunnels/happy-pond-1234567"+query+"&includePorts=true", alice, nil, nil)
	if ports, _ := withPorts["ports"].([]any); len(ports) != 1 {
		t.Errorf("includePorts=true returned %v", withPorts["ports"])
	}

	// Another user cannot see, change or delete the tunnel.
	f.expect(http.StatusNotFound, http.MethodGet, "/tunnels/happy-pond-1234567"+query, bob, nil, nil)
	f.expect(http.StatusNotFound, http.MethodPut, "/tunnels/happy-pond-1234567"+query, bob, nil, map[string]any{"name": "stolen"})
	f.expect(http.StatusNotFound, http.MethodDelete, "/tunnels/happy-pond-1234567"+query, bob, nil, nil)

	listed := f.expect(http.StatusOK, http.MethodGet, "/tunnels"+query+"&global=true", alice, nil, nil)
	regions := listed["value"].([]any)
	if len(regions) != 1 || regions[0].(map[string]any)["clusterId"] != DefaultClusterID {
		t.Fatalf("list regions = %v", regions)
	}
	if tunnels := regions[0].(map[string]any)["value"].([]any); len(tunnels) != 1 || tunnels[0].(map[string]any)["tunnelId"] != "happy-pond-1234567" {
		t.Errorf("alice's tunnels = %v", tunnels)
	}
	bobs := f.expect(http.StatusOK, http.MethodGet, "/tunnels"+query, bob, nil, nil)
	if tunnels := bobs["value"].([]any)[0].(map[string]any)["value"].([]any); len(tunnels) != 0 {
		t.Errorf("bob's tunnels = %v", tunnels)
	}

	updated := f.expect(http.StatusOK, http.MethodPut, "/tunnels/happy-pond-1234567"+query, alice, updateOnly, map[string]any{"name": "renamed"})
	if updated["name"] != "renamed" {
		t.Errorf("updated tunnel = %v", updated)
	}
	if ports, _ := updated["ports"].([]any); len(ports) != 1 {
		t.Errorf("an update without ports must keep them, got %v", updated["ports"])
	}
	f.expect(http.StatusNotFound, http.MethodPut, "/tunnels/no-such-tunnel"+query, alice, updateOnly, map[string]any{})

	f.expect(http.StatusNoContent, http.MethodDelete, "/tunnels/happy-pond-1234567"+query, alice, nil, nil)
	if len(f.deleted) != 1 || f.deleted[0] != "happy-pond-1234567" {
		t.Errorf("OnTunnelDeleted calls = %v", f.deleted)
	}
	f.expect(http.StatusNotFound, http.MethodGet, "/tunnels/happy-pond-1234567"+query, alice, nil, nil)
	f.expect(http.StatusNotFound, http.MethodDelete, "/tunnels/happy-pond-1234567"+query, alice, nil, nil)
}

func TestTunnelTokenPermissions(t *testing.T) {
	f := newFixture(t)
	tokens := f.createTunnel("tunnel-one", token.ScopeHost, token.ScopeConnect, token.ScopeManage, token.ScopeManagePorts)
	other := f.createTunnel("tunnel-two", token.ScopeManage)
	base := "/tunnels/tunnel-one"
	endpoint := map[string]any{"hostId": "h1", "connectionMode": ConnectionModeTunnelRelay}
	port := map[string]any{"portNumber": 8080}

	connect := tokens[token.ScopeConnect]
	f.expect(http.StatusOK, http.MethodGet, base+query, connect, nil, nil)
	f.expect(http.StatusOK, http.MethodGet, base+"/ports"+query, connect, nil, nil)
	f.expect(http.StatusForbidden, http.MethodPut, base+"/ports/8080"+query, connect, nil, port)
	f.expect(http.StatusForbidden, http.MethodPut, base+"/endpoints/h1-relay"+query, connect, nil, endpoint)
	f.expect(http.StatusForbidden, http.MethodPut, base+query, connect, nil, map[string]any{"name": "x"})
	f.expect(http.StatusForbidden, http.MethodDelete, base+query, connect, nil, nil)
	f.expect(http.StatusForbidden, http.MethodGet, "/tunnels"+query, connect, nil, nil)
	// A token can be renewed for the scope it has, never traded for a broader one.
	renewed := f.expect(http.StatusOK, http.MethodGet, base+query+"&tokenScopes=connect", connect, nil, nil)
	if renewed["accessTokens"].(map[string]any)["connect"] == "" {
		t.Errorf("renewed tokens = %v", renewed["accessTokens"])
	}
	f.expect(http.StatusForbidden, http.MethodGet, base+query+"&tokenScopes=host", connect, nil, nil)

	host := tokens[token.ScopeHost]
	f.expect(http.StatusOK, http.MethodPut, base+"/endpoints/h1-relay"+query, host, nil, endpoint)
	f.expect(http.StatusCreated, http.MethodPut, base+"/ports/8080"+query, host, nil, port)
	f.expect(http.StatusForbidden, http.MethodDelete, base+query, host, nil, nil)

	managePorts := tokens[token.ScopeManagePorts]
	f.expect(http.StatusCreated, http.MethodPut, base+"/ports/8081"+query, managePorts, nil, map[string]any{"portNumber": 8081})
	f.expect(http.StatusForbidden, http.MethodPut, base+"/endpoints/h2-relay"+query, managePorts, nil, endpoint)

	// A token is bound to its tunnel, and cannot create one.
	f.expect(http.StatusForbidden, http.MethodGet, base+query, other[token.ScopeManage], nil, nil)
	f.expect(http.StatusForbidden, http.MethodDelete, base+query, other[token.ScopeManage], nil, nil)
	f.expect(http.StatusForbidden, http.MethodPut, "/tunnels/brand-new"+query, other[token.ScopeManage], nil, map[string]any{})
	f.expect(http.StatusUnauthorized, http.MethodGet, base+query, "tunnel not-a-token", nil, nil)

	manage := tokens[token.ScopeManage]
	f.expect(http.StatusOK, http.MethodPut, base+query, manage, nil, map[string]any{"name": "by-token"})
	f.expect(http.StatusNoContent, http.MethodDelete, base+query, manage, nil, nil)
	// The token outlives the tunnel but no longer opens anything.
	f.expect(http.StatusNotFound, http.MethodGet, base+query, manage, nil, nil)

	// Not even a new tunnel that another user creates under the same id.
	f.expect(http.StatusCreated, http.MethodPut, base+query, bob, createOnly, map[string]any{})
	f.expect(http.StatusNotFound, http.MethodGet, base+query, manage, nil, nil)
	f.expect(http.StatusNotFound, http.MethodGet, base+query, connect, nil, nil)
	f.expect(http.StatusNotFound, http.MethodPut, base+"/endpoints/h3-relay"+query, host, nil, endpoint)
	f.expect(http.StatusOK, http.MethodGet, base+query, bob, nil, nil)
}

func TestPorts(t *testing.T) {
	f := newFixture(t)
	f.createTunnel("tunnel-one")
	base := "/tunnels/tunnel-one/ports"

	created := f.expect(http.StatusCreated, http.MethodPut, base+"/9000"+query, alice, createOnly, map[string]any{"portNumber": 9000, "protocol": "https", "description": "web"})
	if created["portNumber"] != float64(9000) || created["protocol"] != "https" || created["tunnelId"] != "tunnel-one" || created["clusterId"] != DefaultClusterID {
		t.Errorf("created port = %v", created)
	}
	f.expect(http.StatusConflict, http.MethodPut, base+"/9000"+query, alice, createOnly, map[string]any{"portNumber": 9000})
	f.expect(http.StatusNotFound, http.MethodPut, base+"/9001"+query, alice, updateOnly, map[string]any{"portNumber": 9001})
	f.expect(http.StatusOK, http.MethodPut, base+"/9000"+query, alice, updateOnly, map[string]any{"portNumber": 9000, "protocol": "http"})
	// Without a condition the request creates or updates. The body may omit the number.
	f.expect(http.StatusCreated, http.MethodPut, base+"/80"+query, alice, nil, map[string]any{})
	f.expect(http.StatusOK, http.MethodPut, base+"/80"+query, alice, nil, nil)

	listed := f.expect(http.StatusOK, http.MethodGet, base+query, alice, nil, nil)["value"].([]any)
	if len(listed) != 2 || listed[0].(map[string]any)["portNumber"] != float64(80) || listed[1].(map[string]any)["protocol"] != "http" {
		t.Errorf("listed ports = %v", listed)
	}
	if got := f.expect(http.StatusOK, http.MethodGet, base+"/9000"+query, alice, nil, nil); got["protocol"] != "http" {
		t.Errorf("port = %v", got)
	}
	f.expect(http.StatusNotFound, http.MethodGet, base+"/1234"+query, alice, nil, nil)

	f.expect(http.StatusBadRequest, http.MethodPut, base+"/0"+query, alice, nil, map[string]any{})
	f.expect(http.StatusBadRequest, http.MethodPut, base+"/70000"+query, alice, nil, map[string]any{})
	f.expect(http.StatusBadRequest, http.MethodPut, base+"/abc"+query, alice, nil, map[string]any{})
	f.expect(http.StatusBadRequest, http.MethodPut, base+"/9000"+query, alice, nil, map[string]any{"portNumber": 9001})

	f.expect(http.StatusNoContent, http.MethodDelete, base+"/9000"+query, alice, nil, nil)
	f.expect(http.StatusNotFound, http.MethodDelete, base+"/9000"+query, alice, nil, nil)
	f.expect(http.StatusNotFound, http.MethodGet, "/tunnels/no-such-tunnel/ports"+query, alice, nil, nil)
}

func TestEndpoints(t *testing.T) {
	f := newFixture(t)
	f.createTunnel("tunnel-one")
	base := "/tunnels/tunnel-one/endpoints"

	registered := f.expect(http.StatusOK, http.MethodPut, base+"/host-1-relay"+query+"&connectionMode=TunnelRelay", alice, nil,
		map[string]any{"id": "host-1-relay", "hostId": "host-1", "connectionMode": "TunnelRelay", "hostPublicKeys": []string{"key-a"}})
	if registered["hostRelayUri"] != "wss://relay.test"+relay.HostPathPrefix+"tunnel-one" ||
		registered["clientRelayUri"] != "wss://relay.test"+relay.ClientPathPrefix+"tunnel-one" ||
		registered["hostId"] != "host-1" || registered["id"] != "host-1-relay" {
		t.Errorf("registered endpoint = %v", registered)
	}

	// Clients read the endpoint, with the host's public keys, from the tunnel.
	tunnel := f.expect(http.StatusOK, http.MethodGet, "/tunnels/tunnel-one"+query, alice, nil, nil)
	endpoints := tunnel["endpoints"].([]any)
	if len(endpoints) != 1 {
		t.Fatalf("tunnel endpoints = %v", endpoints)
	}
	first := endpoints[0].(map[string]any)
	if keys := first["hostPublicKeys"].([]any); len(keys) != 1 || keys[0] != "key-a" || first["clientRelayUri"] == nil {
		t.Errorf("tunnel endpoint = %v", first)
	}

	// Registering again replaces the endpoint, as a reconnecting host does.
	f.expect(http.StatusOK, http.MethodPut, base+"/host-1-relay"+query, alice, nil,
		map[string]any{"hostId": "host-1", "connectionMode": "TunnelRelay", "hostPublicKeys": []string{"key-b"}})
	tunnel = f.expect(http.StatusOK, http.MethodGet, "/tunnels/tunnel-one"+query, alice, nil, nil)
	if keys := tunnel["endpoints"].([]any)[0].(map[string]any)["hostPublicKeys"].([]any); len(keys) != 1 || keys[0] != "key-b" {
		t.Errorf("endpoint after re-registering = %v", tunnel["endpoints"])
	}

	// A different host process registering takes over: the stale endpoint and its key
	// are dropped, so clients cannot pick it up.
	f.expect(http.StatusOK, http.MethodPut, base+"/host-2-relay"+query, alice, nil,
		map[string]any{"hostId": "host-2", "connectionMode": "TunnelRelay", "hostPublicKeys": []string{"key-c"}})
	tunnel = f.expect(http.StatusOK, http.MethodGet, "/tunnels/tunnel-one"+query, alice, nil, nil)
	if endpoints := tunnel["endpoints"].([]any); len(endpoints) != 1 || endpoints[0].(map[string]any)["id"] != "host-2-relay" {
		t.Fatalf("endpoints after another host registered = %v", endpoints)
	}
	// Many hosts in a row never fill the endpoint list.
	for i := range maxEndpoints + 2 {
		f.expect(http.StatusOK, http.MethodPut, base+"/host-"+strconv.Itoa(i)+"-relay"+query, alice, nil,
			map[string]any{"hostId": "host-" + strconv.Itoa(i), "connectionMode": "TunnelRelay"})
	}
	f.expect(http.StatusOK, http.MethodPut, base+"/host-1-relay"+query, alice, nil,
		map[string]any{"hostId": "host-1", "connectionMode": "TunnelRelay"})

	f.expect(http.StatusBadRequest, http.MethodPut, base+"/x"+query, alice, nil, map[string]any{"hostId": "h", "connectionMode": "LocalNetwork"})
	f.expect(http.StatusBadRequest, http.MethodPut, base+"/x"+query, alice, nil, map[string]any{"connectionMode": "TunnelRelay"})
	f.expect(http.StatusBadRequest, http.MethodPut, base+"/x"+query, alice, nil, map[string]any{"id": "y", "hostId": "h", "connectionMode": "TunnelRelay"})
	f.expect(http.StatusBadRequest, http.MethodPut, base+"/bad%20id"+query, alice, nil, map[string]any{"hostId": "h", "connectionMode": "TunnelRelay"})

	f.expect(http.StatusNoContent, http.MethodDelete, base+"/host-1-relay"+query, alice, nil, nil)
	f.expect(http.StatusNotFound, http.MethodDelete, base+"/host-1-relay"+query, alice, nil, nil)
	if endpoints, _ := f.expect(http.StatusOK, http.MethodGet, "/tunnels/tunnel-one"+query, alice, nil, nil)["endpoints"].([]any); len(endpoints) != 0 {
		t.Errorf("endpoints after the host unregistered = %v", endpoints)
	}
}

func TestRequestValidation(t *testing.T) {
	f := newFixture(t)
	f.createTunnel("tunnel-one")

	f.expect(http.StatusUnauthorized, http.MethodGet, "/tunnels"+query, "", nil, nil)
	f.expect(http.StatusUnauthorized, http.MethodGet, "/tunnels"+query, "Bearer wrong-token", nil, nil)
	f.expect(http.StatusUnauthorized, http.MethodGet, "/tunnels"+query, "Basic YWxpY2U6eA==", nil, nil)
	f.expect(http.StatusBadRequest, http.MethodGet, "/tunnels?api-version=2020-01-01", alice, nil, nil)
	// The version is optional, so plain tools can call the API.
	f.expect(http.StatusOK, http.MethodGet, "/tunnels", alice, nil, nil)

	problem := f.expect(http.StatusBadRequest, http.MethodPut, "/tunnels/Has-Upper"+query, alice, nil, map[string]any{})
	if problem["title"] == "" || problem["status"] != float64(http.StatusBadRequest) {
		t.Errorf("problem body = %v", problem)
	}
	f.expect(http.StatusBadRequest, http.MethodPut, "/tunnels/ab"+query, alice, nil, map[string]any{})
	f.expect(http.StatusBadRequest, http.MethodPut, "/tunnels/-leading"+query, alice, nil, map[string]any{})
	f.expect(http.StatusBadRequest, http.MethodGet, "/tunnels/name:checkNameAvailability"+query, alice, nil, nil)
	f.expect(http.StatusBadRequest, http.MethodPut, "/tunnels/new-tunnel"+query, alice, nil, map[string]any{"tunnelId": "other-id"})
	f.expect(http.StatusBadRequest, http.MethodPut, "/tunnels/new-tunnel"+query, alice, nil, "{not json")
	f.expect(http.StatusBadRequest, http.MethodPut, "/tunnels/new-tunnel"+query, alice, nil, map[string]any{"ports": []map[string]any{{"portNumber": 0}}})
	f.expect(http.StatusBadRequest, http.MethodGet, "/tunnels/tunnel-one"+query+"&tokenScopes=root", alice, nil, nil)
	f.expect(http.StatusRequestEntityTooLarge, http.MethodPut, "/tunnels/new-tunnel"+query, alice, nil,
		map[string]any{"description": strings.Repeat("x", maxBodySize)})

	if _, err := f.store.Get(context.Background(), "new-tunnel"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a refused create must not leave a tunnel behind: %v", err)
	}
}

func TestStaticTokens(t *testing.T) {
	tokens := StaticTokens{"alice-secret-token": {Name: "alice"}}
	cases := map[string]string{
		"Bearer alice-secret-token":  "alice",
		"bearer alice-secret-token":  "alice",
		"Bearer  alice-secret-token": "alice",
		"Bearer alice-secret-toke":   "",
		"Bearer alice-secret-tokenx": "",
		"Bearer ":                    "",
		"alice-secret-token":         "",
		"tunnel alice-secret-token":  "",
		"":                           "",
	}
	for header, want := range cases {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		if header != "" {
			req.Header.Set("Authorization", header)
		}
		user, err := tokens.Authenticate(req)
		if user.Name != want || (err == nil) != (want != "") {
			t.Errorf("Authenticate(%q) = %q, %v; want %q", header, user, err, want)
		}
		if want == "" && !errors.Is(err, ErrInvalidCredentials) {
			t.Errorf("Authenticate(%q) error = %v", header, err)
		}
	}
}

func TestMemoryStoreDoesNotShareState(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStore()
	original := Tunnel{ID: "t1", Instance: "i1", Owner: "alice", Labels: []string{"a"}, Ports: map[int]Port{80: {Number: 80, Labels: []string{"p"}}},
		Endpoints: map[string]Endpoint{"e": {ID: "e", HostPublicKeys: []string{"k"}}}}
	if _, err := store.Create(ctx, original); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Create(ctx, original); !errors.Is(err, ErrExists) {
		t.Fatalf("creating twice returned %v", err)
	}

	// Neither the value passed in nor a value handed out aliases the stored tunnel.
	original.Labels[0] = "changed"
	original.Ports[81] = Port{Number: 81}
	got, _ := store.Get(ctx, "t1")
	got.Endpoints["e"].HostPublicKeys[0] = "changed"
	delete(got.Ports, 80)
	again, _ := store.Get(ctx, "t1")
	if again.Labels[0] != "a" || len(again.Ports) != 1 || again.Ports[80].Labels[0] != "p" || again.Endpoints["e"].HostPublicKeys[0] != "k" {
		t.Errorf("stored tunnel was modified through an alias: %+v", again)
	}

	// A change that fails leaves the tunnel as it was.
	boom := errors.New("boom")
	if _, err := store.Update(ctx, "t1", func(tunnel *Tunnel) error {
		tunnel.Name = "half-done"
		delete(tunnel.Ports, 80)
		return boom
	}); !errors.Is(err, boom) {
		t.Fatalf("Update returned %v", err)
	}
	if after, _ := store.Get(ctx, "t1"); after.Name != "" || len(after.Ports) != 1 {
		t.Errorf("a failed update was stored: %+v", after)
	}

	updated, err := store.Update(ctx, "t1", func(tunnel *Tunnel) error {
		tunnel.Name = "renamed"
		tunnel.ID = "cannot-change"
		tunnel.Instance = "cannot-change-either"
		return nil
	})
	if err != nil || updated.Name != "renamed" || updated.ID != "t1" || updated.Instance != "i1" {
		t.Errorf("Update = %+v, %v", updated, err)
	}
	if _, err := store.Update(ctx, "missing", func(*Tunnel) error { return nil }); !errors.Is(err, ErrNotFound) {
		t.Errorf("updating a missing tunnel returned %v", err)
	}

	_, _ = store.Create(ctx, Tunnel{ID: "a0", Owner: "alice"})
	_, _ = store.Create(ctx, Tunnel{ID: "b0", Owner: "bob"})
	owned, _ := store.ListByOwner(ctx, "alice")
	if len(owned) != 2 || owned[0].ID != "a0" || owned[1].ID != "t1" {
		t.Errorf("alice's tunnels = %+v", owned)
	}
	if err := store.Delete(ctx, "t1"); err != nil {
		t.Fatal(err)
	}
	if err := store.Delete(ctx, "t1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleting twice returned %v", err)
	}
}

func TestRelayAuthorizer(t *testing.T) {
	f := newFixture(t)
	tokens := f.createTunnel("tunnel-one", token.ScopeHost, token.ScopeConnect)
	other := f.createTunnel("tunnel-two", token.ScopeHost)
	authorizer := NewRelayAuthorizer(f.signer, f.store)

	authorize := func(auth, tunnelID string, scope relay.Scope) error {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		_, err := authorizer.Authorize(req, tunnelID, scope)
		return err
	}

	if err := authorize(tokens[token.ScopeHost], "tunnel-one", relay.ScopeHost); err != nil {
		t.Errorf("host token on the host endpoint: %v", err)
	}
	// The authorizer names the instance the token was issued for.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", tokens[token.ScopeHost])
	stored, _ := f.store.Get(context.Background(), "tunnel-one")
	if instance, err := authorizer.Authorize(req, "tunnel-one", relay.ScopeHost); err != nil || instance != stored.Instance || instance == "" {
		t.Errorf("Authorize = %q, %v; want the instance %q", instance, err, stored.Instance)
	}
	if err := authorize(tokens[token.ScopeConnect], "tunnel-one", relay.ScopeConnect); err != nil {
		t.Errorf("connect token on the client endpoint: %v", err)
	}
	cases := []struct {
		name     string
		auth     string
		tunnelID string
		scope    relay.Scope
		want     error
	}{
		{"connect token on the host endpoint", tokens[token.ScopeConnect], "tunnel-one", relay.ScopeHost, relay.ErrForbidden},
		{"host token on the client endpoint", tokens[token.ScopeHost], "tunnel-one", relay.ScopeConnect, relay.ErrForbidden},
		{"token of another tunnel", other[token.ScopeHost], "tunnel-one", relay.ScopeHost, relay.ErrForbidden},
		{"no token", "", "tunnel-one", relay.ScopeHost, relay.ErrUnauthorized},
		{"user credentials", alice, "tunnel-one", relay.ScopeHost, relay.ErrUnauthorized},
		{"garbage token", "tunnel garbage", "tunnel-one", relay.ScopeHost, relay.ErrUnauthorized},
	}
	for _, tc := range cases {
		if err := authorize(tc.auth, tc.tunnelID, tc.scope); !errors.Is(err, tc.want) {
			t.Errorf("%s: Authorize returned %v, want %v", tc.name, err, tc.want)
		}
	}

	f.expect(http.StatusNoContent, http.MethodDelete, "/tunnels/tunnel-one"+query, alice, nil, nil)
	if err := authorize(tokens[token.ScopeHost], "tunnel-one", relay.ScopeHost); !errors.Is(err, relay.ErrNotFound) {
		t.Errorf("after the tunnel was deleted: Authorize returned %v", err)
	}
	f.expect(http.StatusCreated, http.MethodPut, "/tunnels/tunnel-one"+query, bob, createOnly, map[string]any{})
	for _, scope := range []string{token.ScopeHost, token.ScopeConnect} {
		if err := authorize(tokens[scope], "tunnel-one", relay.Scope(scope)); !errors.Is(err, relay.ErrNotFound) {
			t.Errorf("old %s token on a recreated tunnel: Authorize returned %v", scope, err)
		}
	}
}

func TestCallerGroups(t *testing.T) {
	signer, _ := token.NewSigner(bytes.Repeat([]byte{3}, token.MinKeySize), "test")
	api, err := New(Config{Authenticator: StaticTokens{
		"alice-secret-token": {Name: "alice", Groups: []string{"dev"}},
		"agent-secret-token": {Name: "agent", Groups: []string{"system:serviceaccounts", AuthenticatedGroup}},
		"bob-secret-token-1": {Name: "bob"},
	}, Store: NewMemoryStore(), Signer: signer, RelayURL: "wss://relay.test"})
	if err != nil {
		t.Fatal(err)
	}
	for tok, want := range map[string][]string{
		"alice-secret-token": {"dev", AuthenticatedGroup},
		"agent-secret-token": {"system:serviceaccounts", AuthenticatedGroup},
		"bob-secret-token-1": {AuthenticatedGroup},
	} {
		req := httptest.NewRequest(http.MethodGet, "/tunnels", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		c, apiErr := api.identify(req)
		if apiErr != nil || !slices.Equal(c.groups, want) {
			t.Errorf("%s: groups %v, %v; want %v", tok, c.groups, apiErr, want)
		}
	}
}

func TestNewValidatesConfig(t *testing.T) {
	signer, _ := token.NewSigner(bytes.Repeat([]byte{3}, token.MinKeySize), "test")
	valid := Config{Authenticator: StaticTokens{}, Store: NewMemoryStore(), Signer: signer, RelayURL: "wss://relay.test"}
	if _, err := New(valid); err != nil {
		t.Fatalf("a valid config was refused: %v", err)
	}
	for name, change := range map[string]func(*Config){
		"no authenticator": func(c *Config) { c.Authenticator = nil },
		"no store":         func(c *Config) { c.Store = nil },
		"no signer":        func(c *Config) { c.Signer = nil },
		"http relay url":   func(c *Config) { c.RelayURL = "https://relay.test" },
		"empty relay url":  func(c *Config) { c.RelayURL = "" },
	} {
		cfg := valid
		change(&cfg)
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: New must fail", name)
		}
	}
}

func TestRelayURLFromRequest(t *testing.T) {
	signer, _ := token.NewSigner(bytes.Repeat([]byte{3}, token.MinKeySize), "test")
	store := NewMemoryStore()
	if _, err := store.Create(context.Background(), Tunnel{ID: "tunnel-one", Owner: "alice",
		Endpoints: map[string]Endpoint{"e": {ID: "e", HostID: "h", ConnectionMode: ConnectionModeTunnelRelay}}}); err != nil {
		t.Fatal(err)
	}
	newAPI := func(fromRequest bool) http.Handler {
		api, err := New(Config{
			Authenticator:       StaticTokens{"alice-secret-token": {Name: "alice"}},
			Store:               store,
			Signer:              signer,
			RelayURL:            "wss://public.example",
			RelayURLFromRequest: fromRequest,
			Logger:              slog.New(slog.NewTextHandler(io.Discard, nil)),
		})
		if err != nil {
			t.Fatal(err)
		}
		return api.Handler()
	}
	clientURI := func(handler http.Handler, host, forwardedProto string) string {
		req := httptest.NewRequest(http.MethodGet, "/tunnels/tunnel-one"+query, nil)
		req.Host = host
		req.Header.Set("Authorization", alice)
		if forwardedProto != "" {
			req.Header.Set("X-Forwarded-Proto", forwardedProto)
		}
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, req)
		var body tunnelJSON
		if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil || len(body.Endpoints) != 1 {
			t.Fatalf("response %d %q: %v", recorder.Code, recorder.Body.String(), err)
		}
		return body.Endpoints[0].ClientRelayURI
	}

	fixed, fromRequest := newAPI(false), newAPI(true)
	if got := clientURI(fixed, "localhost:18080", ""); got != "wss://public.example"+relay.ClientPathPrefix+"tunnel-one" {
		t.Errorf("fixed relay URL = %q", got)
	}
	cases := map[[2]string]string{
		{"tunnel-server.vstunnel.svc:8080", ""}: "ws://tunnel-server.vstunnel.svc:8080",
		{"localhost:18080", ""}:                 "ws://localhost:18080",
		{"tunnel.example.com", "https"}:         "wss://tunnel.example.com",
	}
	for in, want := range cases {
		if got := clientURI(fromRequest, in[0], in[1]); got != want+relay.ClientPathPrefix+"tunnel-one" {
			t.Errorf("host %q, proto %q: relay URL = %q, want %s", in[0], in[1], got, want)
		}
	}
}

// A tunnel's host identity, such as an agent's ServiceAccount, may serve the tunnel
// but not change it, delete it or obtain other kinds of tokens.
func TestHostIdentity(t *testing.T) {
	f := newFixture(t)
	f.createTunnel("tunnel-one")
	f.createTunnel("tunnel-two")
	const agentIdentity = "system:serviceaccount:dev:agent"
	if _, err := f.store.Update(context.Background(), "tunnel-one", func(*Tunnel) error { return nil }); err != nil {
		t.Fatal(err)
	}
	// The store owns the host identity; set it as a Kubernetes store would.
	f.store.mu.Lock()
	tunnel := f.store.tunnels["tunnel-one"]
	tunnel.HostIdentity = agentIdentity
	f.store.tunnels["tunnel-one"] = tunnel
	f.store.mu.Unlock()

	api, err := New(Config{
		Authenticator: StaticTokens{"agent-sa-token-123": {Name: agentIdentity}},
		Store:         f.store,
		Signer:        f.signer,
		RelayURL:      "wss://relay.test",
		Logger:        slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(api.Handler())
	defer server.Close()
	f.server = server
	agent := "Bearer agent-sa-token-123"
	base := "/tunnels/tunnel-one"

	got := f.expect(http.StatusOK, http.MethodGet, base+query+"&tokenScopes=host&includePorts=true", agent, nil, nil)
	hostToken, _ := got["accessTokens"].(map[string]any)["host"].(string)
	if claims, err := f.signer.Verify(hostToken); err != nil || !claims.HasScope(token.ScopeHost) || claims.TunnelID != "tunnel-one" {
		t.Fatalf("host token: %+v, %v", claims, err)
	}
	f.expect(http.StatusOK, http.MethodPut, base+"/endpoints/h1-relay"+query, agent, nil,
		map[string]any{"hostId": "h1", "connectionMode": "TunnelRelay"})
	f.expect(http.StatusNoContent, http.MethodDelete, base+"/endpoints/h1-relay"+query, agent, nil, nil)

	// The tunnel's ports are declared by its definition: neither the host identity nor
	// a host token issued to it may change them.
	for _, auth := range []string{agent, "tunnel " + hostToken} {
		f.expect(http.StatusForbidden, http.MethodPut, base+"/ports/2222"+query, auth, nil, map[string]any{"portNumber": 2222})
		f.expect(http.StatusForbidden, http.MethodDelete, base+"/ports/8080"+query, auth, nil, nil)
	}

	f.expect(http.StatusForbidden, http.MethodGet, base+query+"&tokenScopes=connect", agent, nil, nil)
	f.expect(http.StatusForbidden, http.MethodGet, base+query+"&tokenScopes=manage", agent, nil, nil)
	f.expect(http.StatusNotFound, http.MethodPut, base+query, agent, nil, map[string]any{"name": "taken over"})
	f.expect(http.StatusNotFound, http.MethodDelete, base+query, agent, nil, nil)
	f.expect(http.StatusNotFound, http.MethodGet, "/tunnels/tunnel-two"+query, agent, nil, nil)
	if tunnels := f.expect(http.StatusOK, http.MethodGet, "/tunnels"+query, agent, nil, nil)["value"].([]any)[0].(map[string]any)["value"].([]any); len(tunnels) != 0 {
		t.Errorf("a host identity must not list tunnels it does not own: %v", tunnels)
	}
}
