// Package controller holds the operator's reconcilers.
package controller

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/remote-tunnel/remote-tunnel/api/v1alpha1"
)

const (
	// WorkspaceLabel names the workspace an object belongs to.
	WorkspaceLabel = "remote-tunnel.github.io/workspace"
	// podSpecHashAnnotation records the hash of the pod spec a pod was created from;
	// a pod whose hash no longer matches its workspace is replaced.
	podSpecHashAnnotation = "remote-tunnel.github.io/pod-spec-hash"

	agentDir      = "/opt/remote-tunnel/bin"
	agentTokenDir = "/var/run/secrets/remote-tunnel"
	workspaceName = "workspace"
	installerName = "install-agent"
	conflictRetry = 200 * time.Millisecond
	// conflictRecheck is how often a workspace blocked by an object that belongs to
	// something else checks again: removing that object sends no event here.
	conflictRecheck = 30 * time.Second
	podGoneRetry    = 2 * time.Second
	defaultSeconds  = 3600
)

// AgentConfig says how workspaces get and run the tunnel agent.
type AgentConfig struct {
	// ServerURL is the tunnel server's base URL as seen from the workspace pods.
	ServerURL string
	// Image holds the agent. An init container runs Command with "install DIR" to
	// copy the agent into the workspace pod.
	Image string
	// Command runs the agent in Image; it defaults to /tunnel-agent.
	Command []string
	// HostPath, if set, is a directory on the node mounted read-only at the same path
	// into the init container. It is for development clusters without an agent
	// image: Image can then be any image, and Command a path in HostPath.
	HostPath string
	// TokenAudience is the audience of the ServiceAccount token the agent presents to
	// the tunnel server; it defaults to "remote-tunnel".
	TokenAudience string
	// TokenExpirationSeconds is the lifetime of that token; it defaults to an hour.
	TokenExpirationSeconds int64
}

func (a AgentConfig) withDefaults() (AgentConfig, error) {
	if a.ServerURL == "" || a.Image == "" {
		return a, errors.New("controller: the agent's server URL and image are required")
	}
	if len(a.Command) == 0 {
		a.Command = []string{"/tunnel-agent"}
	}
	if a.TokenAudience == "" {
		a.TokenAudience = "remote-tunnel"
	}
	if a.TokenExpirationSeconds == 0 {
		a.TokenExpirationSeconds = defaultSeconds
	}
	return a, nil
}

// WorkspaceReconciler turns each Workspace into a pod with the tunnel agent, the
// ServiceAccount the agent authenticates as, the Tunnel it serves and, if asked for,
// a PersistentVolumeClaim for the workspace folder.
//
// The Tunnel lives in the workspace's namespace and names the ServiceAccount there as
// its host, so workspaces must be in the namespace whose Tunnels the tunnel server
// keeps.
type WorkspaceReconciler struct {
	Client client.Client
	Scheme *runtime.Scheme
	Agent  AgentConfig
	// PublicURL is the base URL under which editors reach the tunnel server. When set,
	// each Workspace's status.uri names it, so the link opens without the editor being
	// signed in to that server first.
	PublicURL string
	// AccessPolicies says the AccessPolicy CRD is installed, so spec.access can be
	// turned into AccessPolicies. Without it, workspaces that set spec.access say so in
	// their AccessApplied condition.
	AccessPolicies bool
}

// +kubebuilder:rbac:groups=remote-tunnel.github.io,resources=workspaces,verbs=get;list;watch
// +kubebuilder:rbac:groups=remote-tunnel.github.io,resources=workspaces/status,verbs=get;update
// +kubebuilder:rbac:groups=remote-tunnel.github.io,resources=workspaces/finalizers,verbs=update
// +kubebuilder:rbac:groups=remote-tunnel.github.io,resources=tunnels,verbs=get;list;watch;create;update
// +kubebuilder:rbac:groups=remote-tunnel.github.io,resources=accesspolicies,verbs=get;list;watch;create;update;delete
// +kubebuilder:rbac:groups="",resources=pods,verbs=get;list;watch;create;delete
// +kubebuilder:rbac:groups="",resources=serviceaccounts,verbs=get;list;watch;create;update
// +kubebuilder:rbac:groups="",resources=persistentvolumeclaims,verbs=get;list;watch;create;update
// +kubebuilder:rbac:groups=coordination.k8s.io,resources=leases,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=events,verbs=create;patch

// SetupWithManager registers the reconciler with mgr.
func (r *WorkspaceReconciler) SetupWithManager(mgr ctrl.Manager) error {
	agent, err := r.Agent.withDefaults()
	if err != nil {
		return err
	}
	r.Agent = agent
	builder := ctrl.NewControllerManagedBy(mgr).
		For(&v1alpha1.Workspace{}).
		Owns(&corev1.Pod{}).
		Owns(&corev1.ServiceAccount{}).
		Owns(&corev1.PersistentVolumeClaim{}).
		Owns(&v1alpha1.Tunnel{})
	if r.AccessPolicies {
		builder = builder.Owns(&v1alpha1.AccessPolicy{})
	}
	return builder.Complete(r)
}

// conflictError reports an object the workspace needs that belongs to something else.
type conflictError struct{ kind, name string }

func (e conflictError) Error() string {
	return fmt.Sprintf("%s %s exists and does not belong to this workspace", e.kind, e.name)
}

// Reconcile implements reconcile.Reconciler.
func (r *WorkspaceReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := logf.FromContext(ctx)
	ws := &v1alpha1.Workspace{}
	if err := r.Client.Get(ctx, req.NamespacedName, ws); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !ws.DeletionTimestamp.IsZero() {
		// The garbage collector removes what the workspace owns.
		return ctrl.Result{}, nil
	}

	result, err := r.reconcileObjects(ctx, ws)
	var conflict conflictError
	switch {
	case errors.As(err, &conflict):
		log.Info("workspace blocked", "reason", err.Error())
		return r.updateStatus(ctx, ws, failed("Conflict", err.Error()), ctrl.Result{RequeueAfter: conflictRecheck})
	case apierrors.IsConflict(err):
		return ctrl.Result{RequeueAfter: conflictRetry}, nil
	case err != nil:
		return ctrl.Result{}, err
	}
	return r.updateStatus(ctx, ws, result.status, result.requeue)
}

// observed is what reconcileObjects found, for the status.
type observed struct {
	status  statusUpdate
	requeue ctrl.Result
}

func (r *WorkspaceReconciler) reconcileObjects(ctx context.Context, ws *v1alpha1.Workspace) (observed, error) {
	if err := r.ensureServiceAccount(ctx, ws); err != nil {
		return observed{}, err
	}
	tunnel, err := r.ensureTunnel(ctx, ws)
	if err != nil {
		return observed{}, err
	}
	resizeRefused, err := r.ensureStorage(ctx, ws)
	if err != nil {
		return observed{}, err
	}
	pod, requeue, err := r.ensurePod(ctx, ws)
	if err != nil {
		return observed{}, err
	}
	// Sharing comes last: a workspace runs whether or not it can be shared.
	accessRefused, err := r.ensureAccessPolicies(ctx, ws)
	var conflict conflictError
	if errors.As(err, &conflict) {
		// Removing the other policy sends no event here, so check again later.
		accessRefused, err = err.Error(), nil
		if requeue.RequeueAfter == 0 || requeue.RequeueAfter > conflictRecheck {
			requeue.RequeueAfter = conflictRecheck
		}
	}
	if err != nil {
		return observed{}, err
	}
	status := podStatus(pod, tunnel)
	status.resizeRefused = resizeRefused
	status.accessRefused = accessRefused
	return observed{status: status, requeue: requeue}, nil
}

func serviceAccountName(ws *v1alpha1.Workspace) string { return ws.Name + "-agent" }
func claimName(ws *v1alpha1.Workspace) string          { return ws.Name + "-workspace" }

func (r *WorkspaceReconciler) labels(ws *v1alpha1.Workspace) map[string]string {
	return map[string]string{
		WorkspaceLabel:                 ws.Name,
		"app.kubernetes.io/name":       "workspace",
		"app.kubernetes.io/managed-by": "tunnel-operator",
	}
}

// own makes ws the controller of obj, refusing an existing object that belongs to
// something else.
func (r *WorkspaceReconciler) own(ws *v1alpha1.Workspace, obj client.Object, kind string) error {
	created := obj.GetCreationTimestamp()
	if !created.IsZero() && !metav1.IsControlledBy(obj, ws) {
		return conflictError{kind: kind, name: obj.GetName()}
	}
	labels := obj.GetLabels()
	if labels == nil {
		labels = map[string]string{}
	}
	for k, v := range r.labels(ws) {
		labels[k] = v
	}
	obj.SetLabels(labels)
	return controllerutil.SetControllerReference(ws, obj, r.Scheme)
}

func (r *WorkspaceReconciler) ensureServiceAccount(ctx context.Context, ws *v1alpha1.Workspace) error {
	sa := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: serviceAccountName(ws), Namespace: ws.Namespace}}
	_, err := controllerutil.CreateOrUpdate(ctx, r.Client, sa, func() error {
		if err := r.own(ws, sa, "ServiceAccount"); err != nil {
			return err
		}
		// The agent gets a token for the tunnel server only, not for the API server.
		sa.AutomountServiceAccountToken = ptr.To(false)
		return nil
	})
	if err != nil {
		return fmt.Errorf("reconciling ServiceAccount %s: %w", sa.Name, err)
	}
	return nil
}

func (r *WorkspaceReconciler) ensureTunnel(ctx context.Context, ws *v1alpha1.Workspace) (*v1alpha1.Tunnel, error) {
	tunnel := &v1alpha1.Tunnel{ObjectMeta: metav1.ObjectMeta{Name: ws.Name, Namespace: ws.Namespace}}
	_, err := controllerutil.CreateOrUpdate(ctx, r.Client, tunnel, func() error {
		if err := r.own(ws, tunnel, "Tunnel"); err != nil {
			return err
		}
		// Access policies select tunnels by label, so the tunnel carries the
		// workspace's labels; set them on the Workspace.
		tunnel.Labels = tunnelLabels(ws, r.labels(ws))
		// The workspace defines the tunnel; its Dev Tunnels labels and description stay
		// the owner's to set through the management API.
		tunnel.Spec.Owner = ws.Spec.Owner
		tunnel.Spec.DisplayName = ws.Spec.DisplayName
		tunnel.Spec.Ports = slices.Clone(ws.Spec.Ports)
		tunnel.Spec.Host = &v1alpha1.TunnelHost{ServiceAccount: serviceAccountName(ws)}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("reconciling Tunnel %s: %w", tunnel.Name, err)
	}
	return tunnel, nil
}

func accessPolicyName(ws *v1alpha1.Workspace, index int) string {
	return fmt.Sprintf("%s-access-%d", ws.Name, index)
}

// ensureAccessPolicies turns spec.access into AccessPolicies for the workspace's
// tunnel, one per entry, and removes the ones of entries that are gone. It returns why
// spec.access cannot be applied, if it cannot.
func (r *WorkspaceReconciler) ensureAccessPolicies(ctx context.Context, ws *v1alpha1.Workspace) (refused string, err error) {
	if !r.AccessPolicies {
		if len(ws.Spec.Access) > 0 {
			return "the AccessPolicy CRD is not installed; apply the chart's crds/ and restart the operator", nil
		}
		return "", nil
	}
	wanted := make(map[string]bool, len(ws.Spec.Access))
	for i, access := range ws.Spec.Access {
		policy := &v1alpha1.AccessPolicy{ObjectMeta: metav1.ObjectMeta{Name: accessPolicyName(ws, i), Namespace: ws.Namespace}}
		wanted[policy.Name] = true
		_, err := controllerutil.CreateOrUpdate(ctx, r.Client, policy, func() error {
			if err := r.own(ws, policy, "AccessPolicy"); err != nil {
				return err
			}
			permissions := make([]v1alpha1.AccessPolicyPermission, 0, len(access.Permissions))
			for _, p := range access.Permissions {
				permissions = append(permissions, v1alpha1.AccessPolicyPermission(p))
			}
			policy.Spec = v1alpha1.AccessPolicySpec{
				Subjects:    slices.Clone(access.Subjects),
				Tunnels:     &v1alpha1.AccessPolicyTunnels{Names: []string{ws.Name}},
				Permissions: permissions,
			}
			return nil
		})
		if err != nil {
			return "", fmt.Errorf("reconciling AccessPolicy %s: %w", policy.Name, err)
		}
	}
	existing := &v1alpha1.AccessPolicyList{}
	if err := r.Client.List(ctx, existing, client.InNamespace(ws.Namespace), client.MatchingLabels{WorkspaceLabel: ws.Name}); err != nil {
		return "", fmt.Errorf("listing the workspace's AccessPolicies: %w", err)
	}
	for i := range existing.Items {
		policy := &existing.Items[i]
		if wanted[policy.Name] || !metav1.IsControlledBy(policy, ws) {
			continue
		}
		if err := r.Client.Delete(ctx, policy); client.IgnoreNotFound(err) != nil {
			return "", fmt.Errorf("deleting AccessPolicy %s: %w", policy.Name, err)
		}
	}
	return "", nil
}

// tunnelLabels returns the labels of a workspace's tunnel: the workspace's own labels,
// except those the operator sets (app.kubernetes.io/* and WorkspaceLabel), and the
// operator's. The workspace decides them: labels put on the tunnel otherwise are
// removed.
func tunnelLabels(ws *v1alpha1.Workspace, operator map[string]string) map[string]string {
	labels := make(map[string]string, len(ws.Labels)+len(operator))
	for k, v := range ws.Labels {
		if !operatorLabel(k) {
			labels[k] = v
		}
	}
	maps.Copy(labels, operator)
	return labels
}

func operatorLabel(key string) bool {
	return key == WorkspaceLabel || strings.HasPrefix(key, "app.kubernetes.io/")
}

// ensureStorage creates the workspace's claim. A claim kept from an earlier workspace
// of the same name is taken over, so recreating a workspace finds its files again.
// A larger size grows the claim; if the cluster refuses, for example because the
// storage class cannot expand volumes, the refusal is returned for the status and the
// workspace carries on with the claim as it is.
func (r *WorkspaceReconciler) ensureStorage(ctx context.Context, ws *v1alpha1.Workspace) (resizeRefused string, err error) {
	storage := ws.Spec.Storage
	if storage == nil {
		return "", nil
	}
	pvc := &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: claimName(ws), Namespace: ws.Namespace}}
	var exists bool
	_, err = controllerutil.CreateOrUpdate(ctx, r.Client, pvc, func() error {
		exists = !pvc.CreationTimestamp.IsZero()
		if exists && pvc.Labels[WorkspaceLabel] != ws.Name {
			return conflictError{kind: "PersistentVolumeClaim", name: pvc.Name}
		}
		labels := pvc.Labels
		if labels == nil {
			labels = map[string]string{}
		}
		for k, v := range r.labels(ws) {
			labels[k] = v
		}
		pvc.Labels = labels
		// A retained claim has no owner, so deleting the workspace leaves it. Otherwise
		// the workspace owns it; a reference to an earlier workspace of the same name
		// goes either way.
		pvc.OwnerReferences = slices.DeleteFunc(pvc.OwnerReferences, func(ref metav1.OwnerReference) bool {
			return ref.Kind == "Workspace" && strings.HasPrefix(ref.APIVersion, v1alpha1.GroupVersion.Group+"/") &&
				(storage.RetainOnDelete || ref.UID != ws.UID)
		})
		if !storage.RetainOnDelete {
			if err := controllerutil.SetControllerReference(ws, pvc, r.Scheme); err != nil {
				return err
			}
		}
		if !exists {
			pvc.Spec.AccessModes = []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce}
			pvc.Spec.StorageClassName = storage.StorageClassName
			pvc.Spec.Resources.Requests = corev1.ResourceList{corev1.ResourceStorage: storage.Size}
		}
		return nil
	})
	if err != nil {
		return "", fmt.Errorf("reconciling PersistentVolumeClaim %s: %w", pvc.Name, err)
	}
	// A claim can grow, if its storage class allows, but not shrink. The resize is a
	// separate write so that a refusal does not hold up the rest of the workspace.
	current := pvc.Spec.Resources.Requests[corev1.ResourceStorage]
	if !exists || storage.Size.Cmp(current) <= 0 {
		return "", nil
	}
	pvc.Spec.Resources.Requests = corev1.ResourceList{corev1.ResourceStorage: storage.Size}
	if err := r.Client.Update(ctx, pvc); err != nil {
		if apierrors.IsForbidden(err) || apierrors.IsInvalid(err) {
			return fmt.Sprintf("growing claim %s from %s to %s was refused: %v", pvc.Name, current.String(), storage.Size.String(), err), nil
		}
		return "", fmt.Errorf("growing PersistentVolumeClaim %s: %w", pvc.Name, err)
	}
	return "", nil
}

// ensurePod creates the workspace's pod, and replaces one that no longer matches the
// workspace or has ended. Pods are immutable, so a change means a new pod.
func (r *WorkspaceReconciler) ensurePod(ctx context.Context, ws *v1alpha1.Workspace) (*corev1.Pod, ctrl.Result, error) {
	desired, err := r.desiredPod(ws)
	if err != nil {
		return nil, ctrl.Result{}, err
	}
	pod := &corev1.Pod{}
	err = r.Client.Get(ctx, client.ObjectKeyFromObject(desired), pod)
	switch {
	case apierrors.IsNotFound(err):
		if err := r.Client.Create(ctx, desired); err != nil {
			if apierrors.IsAlreadyExists(err) {
				return nil, ctrl.Result{RequeueAfter: conflictRetry}, nil
			}
			return nil, ctrl.Result{}, fmt.Errorf("creating pod %s: %w", desired.Name, err)
		}
		return desired, ctrl.Result{}, nil
	case err != nil:
		return nil, ctrl.Result{}, fmt.Errorf("reading pod %s: %w", desired.Name, err)
	}
	if !metav1.IsControlledBy(pod, ws) {
		return nil, ctrl.Result{}, conflictError{kind: "Pod", name: pod.Name}
	}
	if !pod.DeletionTimestamp.IsZero() {
		// The old pod is still going away; its deletion event brings us back.
		return pod, ctrl.Result{RequeueAfter: podGoneRetry}, nil
	}
	ended := pod.Status.Phase == corev1.PodFailed || pod.Status.Phase == corev1.PodSucceeded
	if pod.Annotations[podSpecHashAnnotation] != desired.Annotations[podSpecHashAnnotation] || ended {
		logf.FromContext(ctx).Info("replacing the workspace pod", "pod", pod.Name, "ended", ended)
		if err := r.Client.Delete(ctx, pod, client.Preconditions{UID: &pod.UID}); err != nil && !apierrors.IsNotFound(err) {
			return nil, ctrl.Result{}, fmt.Errorf("deleting pod %s: %w", pod.Name, err)
		}
		return nil, ctrl.Result{RequeueAfter: podGoneRetry}, nil
	}
	return pod, ctrl.Result{}, nil
}

// desiredPod builds the workspace's pod.
func (r *WorkspaceReconciler) desiredPod(ws *v1alpha1.Workspace) (*corev1.Pod, error) {
	agent := r.Agent
	agentBin := corev1.VolumeMount{Name: "agent", MountPath: agentDir}
	installer := corev1.Container{
		Name:         installerName,
		Image:        agent.Image,
		Command:      append(slices.Clone(agent.Command), "install", agentDir),
		VolumeMounts: []corev1.VolumeMount{agentBin},
	}
	volumes := []corev1.Volume{
		{Name: "agent", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
		{Name: "tunnel-token", VolumeSource: corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{
			Sources: []corev1.VolumeProjection{{ServiceAccountToken: &corev1.ServiceAccountTokenProjection{
				Audience:          agent.TokenAudience,
				ExpirationSeconds: ptr.To(agent.TokenExpirationSeconds),
				Path:              "token",
			}}},
		}}},
	}
	if agent.HostPath != "" {
		volumes = append(volumes, corev1.Volume{Name: "agent-source", VolumeSource: corev1.VolumeSource{
			HostPath: &corev1.HostPathVolumeSource{Path: agent.HostPath, Type: ptr.To(corev1.HostPathDirectory)},
		}})
		installer.VolumeMounts = append(installer.VolumeMounts, corev1.VolumeMount{Name: "agent-source", MountPath: agent.HostPath, ReadOnly: true})
	}
	if storage := ws.Spec.Storage; storage != nil {
		volumes = append(volumes, corev1.Volume{Name: workspaceName, VolumeSource: corev1.VolumeSource{
			PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: claimName(ws)},
		}})
	} else {
		volumes = append(volumes, corev1.Volume{Name: workspaceName, VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}})
	}

	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: ws.Name, Namespace: ws.Namespace},
		Spec: corev1.PodSpec{
			ServiceAccountName:           serviceAccountName(ws),
			AutomountServiceAccountToken: ptr.To(false),
			// The pause container becomes PID 1 and reaps the processes that editor
			// sessions leave behind.
			ShareProcessNamespace: ptr.To(true),
			RestartPolicy:         corev1.RestartPolicyAlways,
			InitContainers:        []corev1.Container{installer},
			Containers: []corev1.Container{{
				Name:            workspaceName,
				Image:           ws.Spec.Image,
				ImagePullPolicy: ws.Spec.ImagePullPolicy,
				Command:         []string{agentDir + "/tunnel-agent"},
				Args:            r.agentArgs(ws),
				WorkingDir:      v1alpha1.WorkspaceMountPath,
				Env:             slices.Clone(ws.Spec.Env),
				Resources:       *ws.Spec.Resources.DeepCopy(),
				VolumeMounts: []corev1.VolumeMount{
					{Name: "agent", MountPath: agentDir, ReadOnly: true},
					{Name: "tunnel-token", MountPath: agentTokenDir, ReadOnly: true},
					{Name: workspaceName, MountPath: v1alpha1.WorkspaceMountPath},
				},
			}},
			Volumes: volumes,
		},
	}
	hash, err := specHash(&pod.Spec)
	if err != nil {
		return nil, err
	}
	pod.Annotations = map[string]string{podSpecHashAnnotation: hash}
	if err := r.own(ws, pod, "Pod"); err != nil {
		return nil, err
	}
	return pod, nil
}

func (r *WorkspaceReconciler) agentArgs(ws *v1alpha1.Workspace) []string {
	args := []string{
		"-server=" + r.Agent.ServerURL,
		"-tunnel=" + ws.Name,
		"-managed",
		"-token-file=" + agentTokenDir + "/token",
		// Servers go to ~/.vscode-server of the image's user, as with Remote-SSH, which
		// keeps them out of the workspace folder; they are downloaded again after a pod
		// restart unless the image puts the home directory on persistent storage.
		"-vscode",
	}
	// The agent picks each editor's server itself; this covers editors that do not say
	// which they are.
	if server := ws.Spec.VSCode.Server; server != "" && server != v1alpha1.VSCodeServerVSCodium {
		args = append(args, "-vscode-server-default="+server)
	}
	if len(ws.Spec.Command) > 0 {
		args = append(append(append(args, "--"), ws.Spec.Command...), ws.Spec.Args...)
	}
	return args
}

func specHash(spec *corev1.PodSpec) (string, error) {
	data, err := json.Marshal(spec)
	if err != nil {
		return "", fmt.Errorf("hashing the pod spec: %w", err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:8]), nil
}

// statusUpdate is the phase and Ready condition to report.
type statusUpdate struct {
	phase   v1alpha1.WorkspacePhase
	ready   metav1.ConditionStatus
	reason  string
	message string
	podName string
	// resizeRefused explains why the claim could not grow, if it could not.
	resizeRefused string
	// accessRefused explains why spec.access could not be applied, if it could not.
	accessRefused string
}

func failed(reason, message string) statusUpdate {
	return statusUpdate{phase: v1alpha1.WorkspaceFailed, ready: metav1.ConditionFalse, reason: reason, message: message}
}

// podStatus derives the workspace's state from its pod and its tunnel.
func podStatus(pod *corev1.Pod, tunnel *v1alpha1.Tunnel) statusUpdate {
	if pod == nil {
		return statusUpdate{phase: v1alpha1.WorkspacePending, ready: metav1.ConditionFalse, reason: "PodCreating", message: "The workspace pod is being created."}
	}
	update := statusUpdate{podName: pod.Name, ready: metav1.ConditionFalse}
	if pod.Status.Phase != corev1.PodRunning {
		update.phase, update.reason, update.message = v1alpha1.WorkspacePending, "PodPending", "The workspace pod is not running yet."
		if reason, message := waitingReason(pod); reason != "" {
			update.reason, update.message = reason, message
		}
		return update
	}
	if meta.IsStatusConditionTrue(tunnel.Status.Conditions, v1alpha1.TunnelConditionHostConnected) {
		update.phase, update.ready, update.reason, update.message = v1alpha1.WorkspaceRunning, metav1.ConditionTrue, "Connected", "The agent serves the tunnel; editors can connect."
		return update
	}
	update.phase, update.reason, update.message = v1alpha1.WorkspaceStarting, "AgentConnecting", "The pod runs; its agent has not connected to the tunnel server yet."
	if reason, message := waitingReason(pod); reason != "" {
		update.reason, update.message = reason, message
	}
	return update
}

// waitingReason returns why a container of the pod waits, such as ErrImagePull or
// CrashLoopBackOff.
func waitingReason(pod *corev1.Pod) (string, string) {
	for _, statuses := range [][]corev1.ContainerStatus{pod.Status.InitContainerStatuses, pod.Status.ContainerStatuses} {
		for _, status := range statuses {
			if waiting := status.State.Waiting; waiting != nil && waiting.Reason != "" && waiting.Reason != "PodInitializing" && waiting.Reason != "ContainerCreating" {
				message := fmt.Sprintf("container %s: %s", status.Name, waiting.Reason)
				if waiting.Message != "" {
					message += ": " + waiting.Message
				}
				return waiting.Reason, message
			}
		}
	}
	return "", ""
}

// ConnectURI is the editor URI that opens a workspace's folder through its tunnel. With
// a publicURL the authority also names the server: vstunnel+<tunnel>.<hex>, where <hex>
// is the lowercase hex of {"server": publicURL}, the format the editor extension parses
// (src/authority.ts). It never carries a token: status is readable by everyone who may
// read the Workspace.
func ConnectURI(tunnelID, publicURL string) string {
	authority := "vstunnel+" + tunnelID
	if publicURL != "" {
		// Marshaling a struct of one string cannot fail.
		details, _ := json.Marshal(struct {
			Server string `json:"server"`
		}{strings.TrimRight(publicURL, "/")})
		authority += "." + hex.EncodeToString(details)
	}
	return "vscode-remote://" + authority + v1alpha1.WorkspaceMountPath
}

func (r *WorkspaceReconciler) updateStatus(ctx context.Context, ws *v1alpha1.Workspace, update statusUpdate, result ctrl.Result) (ctrl.Result, error) {
	status := *ws.Status.DeepCopy()
	status.ObservedGeneration = ws.Generation
	status.Phase = update.phase
	status.TunnelID = ws.Name
	status.URI = ConnectURI(ws.Name, r.PublicURL)
	status.PodName = update.podName
	meta.SetStatusCondition(&status.Conditions, metav1.Condition{
		Type:               v1alpha1.WorkspaceConditionReady,
		Status:             update.ready,
		Reason:             update.reason,
		Message:            truncate(update.message, 1024),
		ObservedGeneration: ws.Generation,
	})
	if update.resizeRefused != "" {
		meta.SetStatusCondition(&status.Conditions, metav1.Condition{
			Type:               v1alpha1.WorkspaceConditionStorageResized,
			Status:             metav1.ConditionFalse,
			Reason:             "ResizeRefused",
			Message:            truncate(update.resizeRefused, 1024),
			ObservedGeneration: ws.Generation,
		})
	} else {
		meta.RemoveStatusCondition(&status.Conditions, v1alpha1.WorkspaceConditionStorageResized)
	}
	switch {
	case len(ws.Spec.Access) == 0:
		meta.RemoveStatusCondition(&status.Conditions, v1alpha1.WorkspaceConditionAccessApplied)
	case update.accessRefused != "":
		meta.SetStatusCondition(&status.Conditions, metav1.Condition{
			Type:               v1alpha1.WorkspaceConditionAccessApplied,
			Status:             metav1.ConditionFalse,
			Reason:             "AccessNotApplied",
			Message:            truncate(update.accessRefused, 1024),
			ObservedGeneration: ws.Generation,
		})
	default:
		meta.SetStatusCondition(&status.Conditions, metav1.Condition{
			Type:               v1alpha1.WorkspaceConditionAccessApplied,
			Status:             metav1.ConditionTrue,
			Reason:             "AccessPoliciesCreated",
			Message:            fmt.Sprintf("%d AccessPolicies share the workspace", len(ws.Spec.Access)),
			ObservedGeneration: ws.Generation,
		})
	}
	if equality.Semantic.DeepEqual(ws.Status, status) {
		return result, nil
	}
	ws.Status = status
	if err := r.Client.Status().Update(ctx, ws); err != nil {
		if apierrors.IsConflict(err) {
			return ctrl.Result{RequeueAfter: conflictRetry}, nil
		}
		if apierrors.IsNotFound(err) {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, fmt.Errorf("updating the status of workspace %s: %w", ws.Name, err)
	}
	return result, nil
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return strings.ToValidUTF8(s[:max], "")
}
