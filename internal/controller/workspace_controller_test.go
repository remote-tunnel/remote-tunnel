package controller

import (
	"context"
	"encoding/hex"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/uuid"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/remote-tunnel/remote-tunnel/api/v1alpha1"
)

const ns = "remote-tunnel"

type fixture struct {
	t      *testing.T
	client client.Client
	r      *WorkspaceReconciler
}

func newFixture(t *testing.T, objects ...client.Object) *fixture {
	t.Helper()
	return newFixtureWith(t, interceptor.Funcs{}, objects...)
}

// newFixtureWith also intercepts client calls with funcs; its Create is replaced.
func newFixtureWith(t *testing.T, funcs interceptor.Funcs, objects ...client.Object) *fixture {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	for _, obj := range objects {
		stamp(obj)
	}
	c := fake.NewClientBuilder().
		WithScheme(scheme).
		WithStatusSubresource(&v1alpha1.Workspace{}, &v1alpha1.Tunnel{}, &corev1.Pod{}).
		WithObjects(objects...).
		// Like the API server, assign a UID and a creation time.
		WithInterceptorFuncs(withStamping(funcs)).
		Build()
	agent, err := AgentConfig{ServerURL: "http://tunnel-server.remote-tunnel.svc:8080", Image: "ghcr.io/remote-tunnel/agent:test"}.withDefaults()
	if err != nil {
		t.Fatal(err)
	}
	return &fixture{t: t, client: c, r: &WorkspaceReconciler{Client: c, Scheme: scheme, Agent: agent, AccessPolicies: true}}
}

func withStamping(funcs interceptor.Funcs) interceptor.Funcs {
	funcs.Create = func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
		stamp(obj)
		return c.Create(ctx, obj, opts...)
	}
	return funcs
}

func stamp(obj client.Object) {
	if obj.GetUID() == "" {
		obj.SetUID(uuid.NewUUID())
	}
	if created := obj.GetCreationTimestamp(); created.IsZero() {
		obj.SetCreationTimestamp(metav1.NewTime(time.Now()))
	}
}

func workspace(name string, change ...func(*v1alpha1.Workspace)) *v1alpha1.Workspace {
	ws := &v1alpha1.Workspace{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns, Generation: 1},
		Spec: v1alpha1.WorkspaceSpec{
			Owner: "alice",
			Image: "ghcr.io/acme/dev-go:1.27",
			Ports: []v1alpha1.TunnelPort{{Port: 3000, Protocol: "http"}},
		},
	}
	for _, f := range change {
		f(ws)
	}
	return ws
}

func (f *fixture) reconcile(name string) ctrl.Result {
	f.t.Helper()
	result, err := f.r.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKey{Namespace: ns, Name: name}})
	if err != nil {
		f.t.Fatalf("Reconcile: %v", err)
	}
	return result
}

func get[T client.Object](f *fixture, name string, obj T) T {
	f.t.Helper()
	if err := f.client.Get(context.Background(), client.ObjectKey{Namespace: ns, Name: name}, obj); err != nil {
		f.t.Fatalf("get %T %s: %v", obj, name, err)
	}
	return obj
}

func (f *fixture) status(name string) v1alpha1.WorkspaceStatus {
	f.t.Helper()
	return get(f, name, &v1alpha1.Workspace{}).Status
}

// setPod gives the workspace pod a status, as the kubelet would.
func (f *fixture) setPod(name string, status corev1.PodStatus) {
	f.t.Helper()
	pod := get(f, name, &corev1.Pod{})
	pod.Status = status
	if err := f.client.Status().Update(context.Background(), pod); err != nil {
		f.t.Fatal(err)
	}
}

// setHostConnected sets the tunnel's HostConnected condition, as the tunnel server
// would.
func (f *fixture) setHostConnected(name string, connected bool) {
	f.t.Helper()
	tunnel := get(f, name, &v1alpha1.Tunnel{})
	status := metav1.ConditionFalse
	if connected {
		status = metav1.ConditionTrue
	}
	meta.SetStatusCondition(&tunnel.Status.Conditions, metav1.Condition{Type: v1alpha1.TunnelConditionHostConnected, Status: status, Reason: "Test"})
	if err := f.client.Status().Update(context.Background(), tunnel); err != nil {
		f.t.Fatal(err)
	}
}

func TestWorkspaceLifecycle(t *testing.T) {
	ws := workspace("alice-dev")
	f := newFixture(t, ws)
	f.reconcile("alice-dev")

	// The agent's identity: a ServiceAccount without an API token.
	sa := get(f, "alice-dev-agent", &corev1.ServiceAccount{})
	if !metav1.IsControlledBy(sa, ws) || sa.AutomountServiceAccountToken == nil || *sa.AutomountServiceAccountToken {
		t.Errorf("service account: %+v", sa)
	}
	// The tunnel names it as its host.
	tunnel := get(f, "alice-dev", &v1alpha1.Tunnel{})
	if !metav1.IsControlledBy(tunnel, ws) || tunnel.Spec.Owner != "alice" || tunnel.Spec.Host == nil ||
		tunnel.Spec.Host.ServiceAccount != "alice-dev-agent" || len(tunnel.Spec.Ports) != 1 || tunnel.Spec.Ports[0].Port != 3000 {
		t.Errorf("tunnel spec: %+v", tunnel.Spec)
	}

	pod := get(f, "alice-dev", &corev1.Pod{})
	if !metav1.IsControlledBy(pod, ws) || pod.Labels[WorkspaceLabel] != "alice-dev" {
		t.Errorf("pod metadata: %+v", pod.ObjectMeta)
	}
	spec := pod.Spec
	if spec.ServiceAccountName != "alice-dev-agent" || !ptr.Deref(spec.ShareProcessNamespace, false) || ptr.Deref(spec.AutomountServiceAccountToken, true) {
		t.Errorf("pod spec: %+v", spec)
	}
	if len(spec.InitContainers) != 1 || spec.InitContainers[0].Image != "ghcr.io/remote-tunnel/agent:test" ||
		!slices.Equal(spec.InitContainers[0].Command, []string{"/tunnel-agent", "install", agentDir}) {
		t.Errorf("init container: %+v", spec.InitContainers)
	}
	main := spec.Containers[0]
	if main.Image != ws.Spec.Image || main.Command[0] != agentDir+"/tunnel-agent" || main.WorkingDir != "/workspace" {
		t.Errorf("container: %+v", main)
	}
	for _, want := range []string{"-server=http://tunnel-server.remote-tunnel.svc:8080", "-tunnel=alice-dev", "-managed", "-token-file=" + agentTokenDir + "/token", "-vscode"} {
		if !slices.Contains(main.Args, want) {
			t.Errorf("agent args %v lack %s", main.Args, want)
		}
	}
	if slices.Contains(main.Args, "--") || slices.Contains(main.Args, "-vscode-server-default=vscodium") {
		t.Errorf("unexpected agent args: %v", main.Args)
	}
	var token *corev1.ServiceAccountTokenProjection
	for _, volume := range spec.Volumes {
		if volume.Projected != nil {
			token = volume.Projected.Sources[0].ServiceAccountToken
		}
		if volume.Name == workspaceName && volume.EmptyDir == nil {
			t.Errorf("without storage the workspace is an emptyDir: %+v", volume)
		}
	}
	if token == nil || token.Audience != "remote-tunnel" || ptr.Deref(token.ExpirationSeconds, 0) != 3600 {
		t.Errorf("token projection: %+v", token)
	}

	status := f.status("alice-dev")
	if status.Phase != v1alpha1.WorkspacePending || status.TunnelID != "alice-dev" || status.URI != ConnectURI("alice-dev", "") || status.ObservedGeneration != 1 {
		t.Errorf("status after create: %+v", status)
	}

	// An image that cannot be pulled shows in the Ready condition.
	f.setPod("alice-dev", corev1.PodStatus{Phase: corev1.PodPending, ContainerStatuses: []corev1.ContainerStatus{{
		Name: workspaceName, State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "ImagePullBackOff", Message: "not found"}},
	}}})
	f.reconcile("alice-dev")
	ready := meta.FindStatusCondition(f.status("alice-dev").Conditions, v1alpha1.WorkspaceConditionReady)
	if ready == nil || ready.Reason != "ImagePullBackOff" || !strings.Contains(ready.Message, "not found") {
		t.Errorf("Ready while the image cannot be pulled: %+v", ready)
	}

	f.setPod("alice-dev", corev1.PodStatus{Phase: corev1.PodRunning})
	f.reconcile("alice-dev")
	if status := f.status("alice-dev"); status.Phase != v1alpha1.WorkspaceStarting || status.PodName != "alice-dev" {
		t.Errorf("status with the pod running: %+v", status)
	}

	f.setHostConnected("alice-dev", true)
	f.reconcile("alice-dev")
	status = f.status("alice-dev")
	if status.Phase != v1alpha1.WorkspaceRunning || !meta.IsStatusConditionTrue(status.Conditions, v1alpha1.WorkspaceConditionReady) {
		t.Errorf("status with the agent connected: %+v", status)
	}

	// Reconciling again changes nothing.
	before := get(f, "alice-dev", &corev1.Pod{}).ResourceVersion
	f.reconcile("alice-dev")
	if after := get(f, "alice-dev", &corev1.Pod{}).ResourceVersion; after != before {
		t.Error("a second reconcile touched the pod")
	}

	f.setHostConnected("alice-dev", false)
	f.reconcile("alice-dev")
	if status := f.status("alice-dev"); status.Phase != v1alpha1.WorkspaceStarting {
		t.Errorf("status after the agent went away: %+v", status)
	}
}

// Pods are immutable: a change to the workspace replaces its pod.
func TestWorkspaceLabelsReachTheTunnel(t *testing.T) {
	ws := workspace("alice-dev")
	ws.Labels = map[string]string{
		"team":                         "ml",
		"project":                      "llm",
		WorkspaceLabel:                 "someone-else",
		"app.kubernetes.io/managed-by": "kubectl",
	}
	f := newFixture(t, ws)
	f.reconcile("alice-dev")
	tunnel := get(f, "alice-dev", &v1alpha1.Tunnel{})
	want := map[string]string{
		"team":                         "ml",
		"project":                      "llm",
		WorkspaceLabel:                 "alice-dev",
		"app.kubernetes.io/name":       "workspace",
		"app.kubernetes.io/managed-by": "tunnel-operator",
	}
	if !maps.Equal(tunnel.Labels, want) {
		t.Errorf("tunnel labels = %v, want %v", tunnel.Labels, want)
	}

	// The workspace decides: a label removed from it, or put on the tunnel
	// otherwise, goes.
	tunnel.Labels["added-by-hand"] = "x"
	if err := f.client.Update(context.Background(), tunnel); err != nil {
		t.Fatal(err)
	}
	ws = get(f, "alice-dev", &v1alpha1.Workspace{})
	delete(ws.Labels, "project")
	if err := f.client.Update(context.Background(), ws); err != nil {
		t.Fatal(err)
	}
	f.reconcile("alice-dev")
	delete(want, "project")
	if got := get(f, "alice-dev", &v1alpha1.Tunnel{}).Labels; !maps.Equal(got, want) {
		t.Errorf("tunnel labels after the change = %v, want %v", got, want)
	}
}

func TestWorkspaceAccess(t *testing.T) {
	bob := v1alpha1.AccessPolicySubject{Kind: "User", Name: "bob@example.com"}
	ml := v1alpha1.AccessPolicySubject{Kind: "Group", Name: "ml-team"}
	ws := workspace("alice-dev", func(ws *v1alpha1.Workspace) {
		ws.Spec.Access = []v1alpha1.WorkspaceAccess{
			{Subjects: []v1alpha1.AccessPolicySubject{bob}, Permissions: []v1alpha1.WorkspacePermission{"connect"}},
			{Subjects: []v1alpha1.AccessPolicySubject{ml}, Permissions: []v1alpha1.WorkspacePermission{"get", "update"}},
		}
	})
	// A policy someone else made for the workspace, with its label: not the operator's.
	handMade := &v1alpha1.AccessPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "alice-dev-extra", Namespace: ns, Labels: map[string]string{WorkspaceLabel: "alice-dev"}},
		Spec:       v1alpha1.AccessPolicySpec{Subjects: []v1alpha1.AccessPolicySubject{ml}, Permissions: []v1alpha1.AccessPolicyPermission{"get"}},
	}
	f := newFixture(t, ws, handMade)
	f.reconcile("alice-dev")

	first := get(f, "alice-dev-access-0", &v1alpha1.AccessPolicy{})
	if !metav1.IsControlledBy(first, ws) || first.Labels[WorkspaceLabel] != "alice-dev" ||
		first.Spec.Tunnels == nil || !slices.Equal(first.Spec.Tunnels.Names, []string{"alice-dev"}) || first.Spec.Tunnels.Selector != nil ||
		!slices.Equal(first.Spec.Subjects, []v1alpha1.AccessPolicySubject{bob}) ||
		!slices.Equal(first.Spec.Permissions, []v1alpha1.AccessPolicyPermission{"connect"}) {
		t.Errorf("first policy: %+v %+v", first.ObjectMeta, first.Spec)
	}
	second := get(f, "alice-dev-access-1", &v1alpha1.AccessPolicy{})
	if !slices.Equal(second.Spec.Permissions, []v1alpha1.AccessPolicyPermission{"get", "update"}) {
		t.Errorf("second policy: %+v", second.Spec)
	}
	applied := meta.FindStatusCondition(f.status("alice-dev").Conditions, v1alpha1.WorkspaceConditionAccessApplied)
	if applied == nil || applied.Status != metav1.ConditionTrue {
		t.Errorf("AccessApplied = %+v", applied)
	}

	// Entries changed and removed: the policies follow.
	ws = get(f, "alice-dev", &v1alpha1.Workspace{})
	ws.Spec.Access = ws.Spec.Access[:1]
	ws.Spec.Access[0].Permissions = []v1alpha1.WorkspacePermission{"connect", "update"}
	if err := f.client.Update(context.Background(), ws); err != nil {
		t.Fatal(err)
	}
	f.reconcile("alice-dev")
	if got := get(f, "alice-dev-access-0", &v1alpha1.AccessPolicy{}).Spec.Permissions; !slices.Equal(got, []v1alpha1.AccessPolicyPermission{"connect", "update"}) {
		t.Errorf("changed permissions = %v", got)
	}
	if err := f.client.Get(context.Background(), client.ObjectKey{Namespace: ns, Name: "alice-dev-access-1"}, &v1alpha1.AccessPolicy{}); !apierrors.IsNotFound(err) {
		t.Errorf("the removed entry's policy is still there: %v", err)
	}

	// No access at all: no policies of the operator's, no condition.
	ws = get(f, "alice-dev", &v1alpha1.Workspace{})
	ws.Spec.Access = nil
	if err := f.client.Update(context.Background(), ws); err != nil {
		t.Fatal(err)
	}
	f.reconcile("alice-dev")
	left := &v1alpha1.AccessPolicyList{}
	if err := f.client.List(context.Background(), left, client.InNamespace(ns)); err != nil {
		t.Fatal(err)
	}
	if len(left.Items) != 1 || left.Items[0].Name != "alice-dev-extra" {
		t.Errorf("policies left: %v", left.Items)
	}
	if c := meta.FindStatusCondition(f.status("alice-dev").Conditions, v1alpha1.WorkspaceConditionAccessApplied); c != nil {
		t.Errorf("AccessApplied without access: %+v", c)
	}
}

func TestWorkspaceAccessConflict(t *testing.T) {
	other := &v1alpha1.AccessPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "alice-dev-access-0", Namespace: ns},
		Spec:       v1alpha1.AccessPolicySpec{Subjects: []v1alpha1.AccessPolicySubject{{Kind: "User", Name: "mallory"}}, Permissions: []v1alpha1.AccessPolicyPermission{"get"}},
	}
	f := newFixture(t, other, workspace("alice-dev", func(ws *v1alpha1.Workspace) {
		ws.Spec.Access = []v1alpha1.WorkspaceAccess{{Subjects: []v1alpha1.AccessPolicySubject{{Kind: "User", Name: "bob"}}, Permissions: []v1alpha1.WorkspacePermission{"connect"}}}
	}))
	if result := f.reconcile("alice-dev"); result.RequeueAfter != conflictRecheck {
		t.Errorf("a blocked share must be checked again: %+v", result)
	}
	// The workspace runs anyway; only sharing is blocked, and the other policy stays.
	get(f, "alice-dev", &corev1.Pod{})
	status := f.status("alice-dev")
	applied := meta.FindStatusCondition(status.Conditions, v1alpha1.WorkspaceConditionAccessApplied)
	if status.Phase == v1alpha1.WorkspaceFailed || applied == nil || applied.Status != metav1.ConditionFalse || !strings.Contains(applied.Message, "does not belong") {
		t.Errorf("status: phase %s, AccessApplied %+v", status.Phase, applied)
	}
	if got := get(f, "alice-dev-access-0", &v1alpha1.AccessPolicy{}).Spec.Subjects[0].Name; got != "mallory" {
		t.Errorf("the other policy was changed: subject %s", got)
	}
}

func TestWorkspaceAccessWithoutTheCRD(t *testing.T) {
	shared := workspace("alice-dev", func(ws *v1alpha1.Workspace) {
		ws.Spec.Access = []v1alpha1.WorkspaceAccess{{Subjects: []v1alpha1.AccessPolicySubject{{Kind: "User", Name: "bob"}}, Permissions: []v1alpha1.WorkspacePermission{"get"}}}
	})
	f := newFixture(t, shared, workspace("bob-dev"))
	f.r.AccessPolicies = false
	f.reconcile("alice-dev")
	f.reconcile("bob-dev")

	// The workspace runs; only its sharing waits for the CRD.
	status := f.status("alice-dev")
	applied := meta.FindStatusCondition(status.Conditions, v1alpha1.WorkspaceConditionAccessApplied)
	if applied == nil || applied.Status != metav1.ConditionFalse || !strings.Contains(applied.Message, "CRD is not installed") {
		t.Errorf("AccessApplied = %+v", applied)
	}
	if status.Phase == v1alpha1.WorkspaceFailed {
		t.Errorf("the workspace failed: %+v", status)
	}
	if c := meta.FindStatusCondition(f.status("bob-dev").Conditions, v1alpha1.WorkspaceConditionAccessApplied); c != nil {
		t.Errorf("a workspace without access got %+v", c)
	}
}

func TestWorkspaceChangeReplacesPod(t *testing.T) {
	f := newFixture(t, workspace("alice-dev"))
	f.reconcile("alice-dev")
	old := get(f, "alice-dev", &corev1.Pod{})

	ws := get(f, "alice-dev", &v1alpha1.Workspace{})
	ws.Spec.Image = "ghcr.io/acme/dev-go:1.28"
	ws.Spec.Command = []string{"sleep"}
	ws.Spec.Args = []string{"infinity"}
	ws.Spec.VSCode = v1alpha1.WorkspaceVSCode{Server: v1alpha1.VSCodeServerVSCode}
	if err := f.client.Update(context.Background(), ws); err != nil {
		t.Fatal(err)
	}
	if result := f.reconcile("alice-dev"); result.RequeueAfter == 0 {
		t.Error("replacing the pod must requeue")
	}
	if err := f.client.Get(context.Background(), client.ObjectKey{Namespace: ns, Name: "alice-dev"}, &corev1.Pod{}); err == nil {
		t.Fatal("the old pod was not deleted")
	}
	f.reconcile("alice-dev")
	pod := get(f, "alice-dev", &corev1.Pod{})
	if pod.UID == old.UID || pod.Spec.Containers[0].Image != "ghcr.io/acme/dev-go:1.28" {
		t.Fatalf("the pod was not replaced: %s", pod.Spec.Containers[0].Image)
	}
	args := pod.Spec.Containers[0].Args
	if !slices.Equal(args[len(args)-3:], []string{"--", "sleep", "infinity"}) {
		t.Errorf("the command must follow --: %v", args)
	}
	if !slices.Contains(args, "-vscode-server-default=vscode") {
		t.Errorf("agent args %v lack -vscode-server-default=vscode", args)
	}

	// An ended pod is replaced too.
	f.setPod("alice-dev", corev1.PodStatus{Phase: corev1.PodFailed, Reason: "Evicted"})
	f.reconcile("alice-dev")
	if err := f.client.Get(context.Background(), client.ObjectKey{Namespace: ns, Name: "alice-dev"}, &corev1.Pod{}); err == nil {
		t.Error("an evicted pod was not deleted")
	}
}

func TestWorkspaceStorage(t *testing.T) {
	size := resource.MustParse("20Gi")
	f := newFixture(t, workspace("alice-dev", func(ws *v1alpha1.Workspace) {
		ws.Spec.Storage = &v1alpha1.WorkspaceStorage{Size: size, StorageClassName: ptr.To("local-path")}
	}))
	f.reconcile("alice-dev")
	ws := get(f, "alice-dev", &v1alpha1.Workspace{})
	pvc := get(f, "alice-dev-workspace", &corev1.PersistentVolumeClaim{})
	if !metav1.IsControlledBy(pvc, ws) || ptr.Deref(pvc.Spec.StorageClassName, "") != "local-path" ||
		pvc.Spec.Resources.Requests.Storage().Cmp(size) != 0 {
		t.Errorf("claim: %+v", pvc)
	}
	pod := get(f, "alice-dev", &corev1.Pod{})
	if !slices.ContainsFunc(pod.Spec.Volumes, func(v corev1.Volume) bool {
		return v.PersistentVolumeClaim != nil && v.PersistentVolumeClaim.ClaimName == "alice-dev-workspace"
	}) {
		t.Errorf("the pod does not mount the claim: %+v", pod.Spec.Volumes)
	}

	// Retaining the claim drops the owner reference, so deleting the workspace keeps
	// it; a larger size grows it.
	ws.Spec.Storage.RetainOnDelete = true
	ws.Spec.Storage.Size = resource.MustParse("30Gi")
	if err := f.client.Update(context.Background(), ws); err != nil {
		t.Fatal(err)
	}
	f.reconcile("alice-dev")
	pvc = get(f, "alice-dev-workspace", &corev1.PersistentVolumeClaim{})
	if len(pvc.OwnerReferences) != 0 || pvc.Spec.Resources.Requests.Storage().String() != "30Gi" {
		t.Errorf("retained claim: owners %v, size %s", pvc.OwnerReferences, pvc.Spec.Resources.Requests.Storage())
	}
}

// A workspace recreated under the same name takes over the claim its predecessor kept.
func TestWorkspaceAdoptsRetainedClaim(t *testing.T) {
	kept := &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{
		Name: "alice-dev-workspace", Namespace: ns, Labels: map[string]string{WorkspaceLabel: "alice-dev"},
	}}
	f := newFixture(t, kept, workspace("alice-dev", func(ws *v1alpha1.Workspace) {
		ws.Spec.Storage = &v1alpha1.WorkspaceStorage{Size: resource.MustParse("1Gi")}
	}))
	f.reconcile("alice-dev")
	ws := get(f, "alice-dev", &v1alpha1.Workspace{})
	if pvc := get(f, "alice-dev-workspace", &corev1.PersistentVolumeClaim{}); !metav1.IsControlledBy(pvc, ws) {
		t.Errorf("the kept claim was not taken over: %+v", pvc.OwnerReferences)
	}
	if status := f.status("alice-dev"); status.Phase == v1alpha1.WorkspaceFailed {
		t.Errorf("status: %+v", status)
	}
}

// Objects that belong to something else are left alone and reported.
func TestWorkspaceConflicts(t *testing.T) {
	for name, existing := range map[string]client.Object{
		"tunnel":          &v1alpha1.Tunnel{ObjectMeta: metav1.ObjectMeta{Name: "alice-dev", Namespace: ns}, Spec: v1alpha1.TunnelSpec{Owner: "bob"}},
		"pod":             &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "alice-dev", Namespace: ns}},
		"service account": &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "alice-dev-agent", Namespace: ns}},
		"claim":           &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: "alice-dev-workspace", Namespace: ns}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, existing, workspace("alice-dev", func(ws *v1alpha1.Workspace) {
				ws.Spec.Storage = &v1alpha1.WorkspaceStorage{Size: resource.MustParse("1Gi")}
			}))
			// Removing the other object sends no event here, so check again later.
			if result := f.reconcile("alice-dev"); result.RequeueAfter != conflictRecheck {
				t.Errorf("a blocked workspace must check again: %+v", result)
			}
			status := f.status("alice-dev")
			ready := meta.FindStatusCondition(status.Conditions, v1alpha1.WorkspaceConditionReady)
			if status.Phase != v1alpha1.WorkspaceFailed || ready == nil || ready.Reason != "Conflict" {
				t.Errorf("status: %+v", status)
			}
			if name == "tunnel" && get(f, "alice-dev", &v1alpha1.Tunnel{}).Spec.Owner != "bob" {
				t.Error("the other tunnel was changed")
			}
		})
	}
}

func TestReconcileMissingWorkspace(t *testing.T) {
	f := newFixture(t)
	if result := f.reconcile("gone"); result != (ctrl.Result{}) {
		t.Errorf("Reconcile of a missing workspace = %+v", result)
	}
	if _, err := (AgentConfig{}).withDefaults(); err == nil {
		t.Error("an agent config without a server URL and image must be refused")
	}
}

func TestDevelopmentAgentSource(t *testing.T) {
	f := newFixture(t, workspace("alice-dev"))
	f.r.Agent.Image = "docker.io/library/debian:bookworm-slim"
	f.r.Agent.Command = []string{"/opt/vstunnel/bin/tunnel-agent"}
	f.r.Agent.HostPath = "/opt/vstunnel/bin"
	f.reconcile("alice-dev")
	installer := get(f, "alice-dev", &corev1.Pod{}).Spec.InitContainers[0]
	if installer.Command[0] != "/opt/vstunnel/bin/tunnel-agent" || !slices.ContainsFunc(installer.VolumeMounts, func(m corev1.VolumeMount) bool {
		return m.MountPath == "/opt/vstunnel/bin" && m.ReadOnly
	}) {
		t.Errorf("installer with a host path: %+v", installer)
	}
}

// A storage class that cannot expand volumes refuses a larger size. The workspace
// reports it and carries on: its pod is still reconciled.
func TestWorkspaceResizeRefused(t *testing.T) {
	refuse := true
	f := newFixtureWith(t, interceptor.Funcs{Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
		if pvc, ok := obj.(*corev1.PersistentVolumeClaim); ok && refuse {
			return apierrors.NewForbidden(schema.GroupResource{Resource: "persistentvolumeclaims"}, pvc.Name,
				errors.New("only dynamically provisioned pvc can be resized and the storageclass that provisions the pvc must support resize"))
		}
		return c.Update(ctx, obj, opts...)
	}}, workspace("alice-dev", func(ws *v1alpha1.Workspace) {
		ws.Spec.Storage = &v1alpha1.WorkspaceStorage{Size: resource.MustParse("5Gi")}
	}))
	f.reconcile("alice-dev")

	ws := get(f, "alice-dev", &v1alpha1.Workspace{})
	ws.Spec.Storage.Size = resource.MustParse("10Gi")
	ws.Spec.Image = "ghcr.io/acme/dev-go:1.28"
	if err := f.client.Update(context.Background(), ws); err != nil {
		t.Fatal(err)
	}
	f.reconcile("alice-dev") // deletes the old pod
	f.reconcile("alice-dev") // creates the new one
	if image := get(f, "alice-dev", &corev1.Pod{}).Spec.Containers[0].Image; image != "ghcr.io/acme/dev-go:1.28" {
		t.Errorf("the pod was not updated while the resize was refused: %s", image)
	}
	resized := meta.FindStatusCondition(f.status("alice-dev").Conditions, v1alpha1.WorkspaceConditionStorageResized)
	if resized == nil || resized.Status != metav1.ConditionFalse || !strings.Contains(resized.Message, "storageclass") {
		t.Fatalf("StorageResized: %+v", resized)
	}
	if size := get(f, "alice-dev-workspace", &corev1.PersistentVolumeClaim{}).Spec.Resources.Requests.Storage(); size.String() != "5Gi" {
		t.Errorf("claim size %s", size)
	}

	// Once the cluster allows it, the claim grows and the condition goes away.
	refuse = false
	f.reconcile("alice-dev")
	if size := get(f, "alice-dev-workspace", &corev1.PersistentVolumeClaim{}).Spec.Resources.Requests.Storage(); size.String() != "10Gi" {
		t.Errorf("claim size after the resize was allowed: %s", size)
	}
	if meta.FindStatusCondition(f.status("alice-dev").Conditions, v1alpha1.WorkspaceConditionStorageResized) != nil {
		t.Error("StorageResized must go away once the claim has grown")
	}
}

func TestConnectURI(t *testing.T) {
	if got, want := ConnectURI("alice-dev", ""), "vscode-remote://vstunnel+alice-dev/workspace"; got != want {
		t.Errorf("without a public URL: got %q, want %q", got, want)
	}
	// The extension's tests decode the same value (src/test/authority.test.ts).
	details := hex.EncodeToString([]byte(`{"server":"https://tunnel.example.com"}`))
	want := "vscode-remote://vstunnel+alice-dev." + details + "/workspace"
	for _, publicURL := range []string{"https://tunnel.example.com", "https://tunnel.example.com/"} {
		if got := ConnectURI("alice-dev", publicURL); got != want {
			t.Errorf("ConnectURI(%q): got %q, want %q", publicURL, got, want)
		}
	}
}
