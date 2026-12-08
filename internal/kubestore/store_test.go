package kubestore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/uuid"
	"sigs.k8s.io/controller-runtime/pkg/cache/informertest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/remote-tunnel/remote-tunnel/api/v1alpha1"
	"github.com/remote-tunnel/remote-tunnel/internal/management"
	"github.com/remote-tunnel/remote-tunnel/internal/token"
)

const namespace = "remote-tunnel"

func testScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	return scheme
}

// newFakeClient returns a fake API client that, like the API server, assigns a UID and
// a creation time on create and keeps status in its own subresource.
func newFakeClient(t *testing.T, extra interceptor.Funcs, objects ...client.Object) client.WithWatch {
	t.Helper()
	funcs := extra
	if funcs.Create == nil {
		funcs.Create = func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			obj.SetUID(uuid.NewUUID())
			obj.SetCreationTimestamp(metav1.NewTime(time.Now().Truncate(time.Second)))
			return c.Create(ctx, obj, opts...)
		}
	}
	return fake.NewClientBuilder().
		WithScheme(testScheme(t)).
		WithStatusSubresource(&v1alpha1.Tunnel{}).
		WithObjects(objects...).
		WithInterceptorFuncs(funcs).
		Build()
}

func newTestStore(t *testing.T, c client.Client) *Store {
	t.Helper()
	store, err := New(c, namespace)
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func getObject(t *testing.T, c client.Client, name string) *v1alpha1.Tunnel {
	t.Helper()
	obj := &v1alpha1.Tunnel{}
	if err := c.Get(context.Background(), client.ObjectKey{Namespace: namespace, Name: name}, obj); err != nil {
		t.Fatal(err)
	}
	return obj
}

func TestCreateAndGet(t *testing.T) {
	ctx := context.Background()
	c := newFakeClient(t, interceptor.Funcs{})
	store := newTestStore(t, c)

	created, err := store.Create(ctx, management.Tunnel{
		ID:     "alice-dev",
		Owner:  "alice",
		Name:   "dev box",
		Labels: []string{"go"},
		Ports: map[int]management.Port{
			8080: {Number: 8080, Protocol: "http"},
			22:   {Number: 22, Name: "ssh"},
		},
		// The store assigns these; whatever the caller passes is ignored.
		Instance:     "ignored",
		HostIdentity: "ignored",
	})
	if err != nil {
		t.Fatal(err)
	}
	obj := getObject(t, c, "alice-dev")
	if created.Instance != string(obj.UID) || created.Instance == "" || created.Created.IsZero() {
		t.Errorf("created tunnel: instance=%q uid=%q created=%v", created.Instance, obj.UID, created.Created)
	}
	if created.HostIdentity != "" {
		t.Errorf("host identity must come from spec.host only, got %q", created.HostIdentity)
	}
	if obj.Spec.Owner != "alice" || obj.Spec.DisplayName != "dev box" || len(obj.Spec.Ports) != 2 ||
		obj.Spec.Ports[0].Port != 22 || obj.Spec.Ports[1].Protocol != "http" {
		t.Errorf("stored spec = %+v", obj.Spec)
	}

	got, err := store.Get(ctx, "alice-dev")
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != "alice-dev" || got.Instance != created.Instance || got.Owner != "alice" ||
		got.Ports[22].Name != "ssh" || got.Ports[8080].Protocol != "http" || got.Labels[0] != "go" {
		t.Errorf("Get = %+v", got)
	}

	if _, err := store.Create(ctx, management.Tunnel{ID: "alice-dev", Owner: "bob"}); !errors.Is(err, management.ErrExists) {
		t.Errorf("creating a taken id returned %v", err)
	}
	if _, err := store.Get(ctx, "missing"); !errors.Is(err, management.ErrNotFound) {
		t.Errorf("getting a missing tunnel returned %v", err)
	}
}

func TestHostIdentityFromSpec(t *testing.T) {
	c := newFakeClient(t, interceptor.Funcs{}, &v1alpha1.Tunnel{
		ObjectMeta: metav1.ObjectMeta{Name: "dev", Namespace: namespace, UID: "uid-1"},
		Spec:       v1alpha1.TunnelSpec{Owner: "alice", Host: &v1alpha1.TunnelHost{ServiceAccount: "dev-agent"}},
	})
	store := newTestStore(t, c)
	got, err := store.Get(context.Background(), "dev")
	if err != nil {
		t.Fatal(err)
	}
	if got.HostIdentity != "system:serviceaccount:remote-tunnel:dev-agent" {
		t.Errorf("host identity = %q", got.HostIdentity)
	}

	// Changes through the management API keep spec.host as it is.
	if _, err := store.Update(context.Background(), "dev", func(tunnel *management.Tunnel) error {
		tunnel.Name = "renamed"
		tunnel.HostIdentity = "system:serviceaccount:remote-tunnel:intruder"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	obj := getObject(t, c, "dev")
	if obj.Spec.DisplayName != "renamed" || obj.Spec.Host == nil || obj.Spec.Host.ServiceAccount != "dev-agent" {
		t.Errorf("spec after update = %+v", obj.Spec)
	}
}

func TestUpdateWritesSpecAndStatus(t *testing.T) {
	ctx := context.Background()
	c := newFakeClient(t, interceptor.Funcs{})
	store := newTestStore(t, c)
	created, err := store.Create(ctx, management.Tunnel{ID: "dev", Owner: "alice"})
	if err != nil {
		t.Fatal(err)
	}

	updated, err := store.Update(ctx, "dev", func(tunnel *management.Tunnel) error {
		tunnel.Ports = map[int]management.Port{3000: {Number: 3000}}
		return nil
	})
	if err != nil || len(updated.Ports) != 1 {
		t.Fatalf("spec update: %+v, %v", updated, err)
	}
	updated, err = store.Update(ctx, "dev", func(tunnel *management.Tunnel) error {
		tunnel.Endpoints = map[string]management.Endpoint{
			"h1-relay": {ID: "h1-relay", HostID: "h1", ConnectionMode: "TunnelRelay", HostPublicKeys: []string{"key"}},
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	obj := getObject(t, c, "dev")
	if len(obj.Status.Endpoints) != 1 || obj.Status.Endpoints[0].HostPublicKeys[0] != "key" {
		t.Errorf("status = %+v", obj.Status)
	}
	if len(obj.Spec.Ports) != 1 || obj.Spec.Ports[0].Port != 3000 {
		t.Errorf("the status update lost the spec: %+v", obj.Spec)
	}
	if updated.Instance != created.Instance || updated.Endpoints["h1-relay"].HostID != "h1" {
		t.Errorf("Update returned %+v", updated)
	}

	// A change that fails is returned as it is and nothing is written.
	boom := errors.New("boom")
	before := getObject(t, c, "dev").ResourceVersion
	if _, err := store.Update(ctx, "dev", func(tunnel *management.Tunnel) error {
		tunnel.Name = "half-done"
		return boom
	}); !errors.Is(err, boom) {
		t.Fatalf("Update returned %v", err)
	}
	if getObject(t, c, "dev").ResourceVersion != before {
		t.Error("a failed change was written")
	}
	if _, err := store.Update(ctx, "missing", func(*management.Tunnel) error { return nil }); !errors.Is(err, management.ErrNotFound) {
		t.Errorf("updating a missing tunnel returned %v", err)
	}
}

func TestUpdateRetriesOnConflict(t *testing.T) {
	ctx := context.Background()
	var conflicts atomic.Int32
	c := newFakeClient(t, interceptor.Funcs{
		Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			// Someone else writes first, once.
			if conflicts.Add(1) == 1 {
				return apierrors.NewConflict(schema.GroupResource{Group: v1alpha1.GroupVersion.Group, Resource: "tunnels"}, obj.GetName(), errors.New("stale"))
			}
			return c.Update(ctx, obj, opts...)
		},
	})
	store := newTestStore(t, c)
	if _, err := store.Create(ctx, management.Tunnel{ID: "dev", Owner: "alice"}); err != nil {
		t.Fatal(err)
	}
	calls := 0
	if _, err := store.Update(ctx, "dev", func(tunnel *management.Tunnel) error {
		calls++
		tunnel.Name = "after conflict"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if calls != 2 || getObject(t, c, "dev").Spec.DisplayName != "after conflict" {
		t.Errorf("change ran %d times; stored name %q", calls, getObject(t, c, "dev").Spec.DisplayName)
	}
}

func TestDeleteAndList(t *testing.T) {
	ctx := context.Background()
	c := newFakeClient(t, interceptor.Funcs{}, &v1alpha1.Tunnel{
		// Same owner, another namespace: not this store's.
		ObjectMeta: metav1.ObjectMeta{Name: "elsewhere", Namespace: "other"},
		Spec:       v1alpha1.TunnelSpec{Owner: "alice"},
	})
	store := newTestStore(t, c)
	for _, tunnel := range []management.Tunnel{{ID: "b-dev", Owner: "alice"}, {ID: "a-dev", Owner: "alice"}, {ID: "bob-dev", Owner: "bob"}} {
		if _, err := store.Create(ctx, tunnel); err != nil {
			t.Fatal(err)
		}
	}
	owned, err := store.ListByOwner(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if len(owned) != 2 || owned[0].ID != "a-dev" || owned[1].ID != "b-dev" {
		t.Errorf("alice's tunnels = %+v", owned)
	}
	if err := store.Delete(ctx, "a-dev"); err != nil {
		t.Fatal(err)
	}
	if err := store.Delete(ctx, "a-dev"); !errors.Is(err, management.ErrNotFound) {
		t.Errorf("deleting twice returned %v", err)
	}
	if _, err := New(c, ""); err == nil {
		t.Error("New must refuse an empty namespace")
	}
}

// TestManagementAPIOnKubernetesStore runs the management API on this store: tokens
// carry the resource UID, so a Tunnel deleted and created again under the same name,
// for example with kubectl, does not accept tokens issued for the old one.
func TestManagementAPIOnKubernetesStore(t *testing.T) {
	c := newFakeClient(t, interceptor.Funcs{})
	store := newTestStore(t, c)
	signer, err := token.NewSigner(bytes.Repeat([]byte{4}, token.MinKeySize), "test")
	if err != nil {
		t.Fatal(err)
	}
	api, err := management.New(management.Config{
		Authenticator: management.StaticTokens{"alice-token-123456": "alice"},
		Store:         store,
		Signer:        signer,
		RelayURL:      "ws://relay.test",
		Logger:        slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(api.Handler())
	defer server.Close()
	call := func(method, path, auth string, body string) (int, map[string]any) {
		req, _ := http.NewRequest(method, server.URL+path, strings.NewReader(body))
		req.Header.Set("Authorization", auth)
		if method == http.MethodPut && strings.Count(path, "/") == 2 && body == "{}" {
			req.Header.Set("If-None-Match", "*")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}

	status, created := call(http.MethodPut, "/tunnels/alice-dev?tokenScopes=connect", "Bearer alice-token-123456", "{}")
	if status != http.StatusCreated {
		t.Fatalf("create status %d: %v", status, created)
	}
	connect := "tunnel " + created["accessTokens"].(map[string]any)["connect"].(string)
	if status, _ := call(http.MethodGet, "/tunnels/alice-dev", connect, ""); status != http.StatusOK {
		t.Fatalf("GET with the connect token: %d", status)
	}

	// Recreate the resource directly, as kubectl delete and apply would.
	obj := getObject(t, c, "alice-dev")
	if err := c.Delete(context.Background(), obj); err != nil {
		t.Fatal(err)
	}
	recreated := &v1alpha1.Tunnel{
		ObjectMeta: metav1.ObjectMeta{Name: "alice-dev", Namespace: namespace},
		Spec:       v1alpha1.TunnelSpec{Owner: "alice"},
	}
	if err := c.Create(context.Background(), recreated); err != nil {
		t.Fatal(err)
	}
	if recreated.UID == obj.UID || recreated.UID == types.UID("") {
		t.Fatalf("the recreated Tunnel must have a new UID")
	}
	if status, _ := call(http.MethodGet, "/tunnels/alice-dev", connect, ""); status != http.StatusNotFound {
		t.Fatalf("GET with a token of the deleted Tunnel: %d, want 404", status)
	}
}

func TestWatchDeletions(t *testing.T) {
	informers := &informertest.FakeInformers{Scheme: testScheme(t)}
	deleted := make(chan string, 2)
	if err := WatchDeletions(context.Background(), informers, func(id string) { deleted <- id }); err != nil {
		t.Fatal(err)
	}
	informer, err := informers.FakeInformerFor(context.Background(), &v1alpha1.Tunnel{})
	if err != nil {
		t.Fatal(err)
	}
	informer.Delete(&v1alpha1.Tunnel{ObjectMeta: metav1.ObjectMeta{Name: "gone", Namespace: namespace}})
	if got := <-deleted; got != "gone" {
		t.Errorf("onDeleted got %q", got)
	}
}
