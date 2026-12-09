package kubestore

import (
	"context"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/source"

	"github.com/remote-tunnel/remote-tunnel/api/v1alpha1"
)

const (
	// hostStatusResync re-checks every Tunnel now and then, in case a host change was
	// missed.
	hostStatusResync = 5 * time.Minute
	// conflictRetry is how soon a status write that lost a race is tried again.
	conflictRetry = 200 * time.Millisecond
	// hostChangeBuffer bounds the host changes waiting to be reconciled.
	hostChangeBuffer = 1024
)

// HostState tells which host serves a tunnel; the relay implements it.
type HostState interface {
	// HostInstance reports whether a host is connected for the tunnel, and for which
	// tunnel instance.
	HostInstance(tunnelID string) (instance string, connected bool)
}

// HostStatusReconciler keeps the HostConnected condition of each Tunnel in step with
// the relay. It runs inside the tunnel server, which alone knows the hosts connected to
// it; the server must run as a single replica.
type HostStatusReconciler struct {
	Client    client.Client
	Hosts     HostState
	Namespace string

	changes chan event.GenericEvent
}

// NewHostStatusReconciler returns a reconciler for the Tunnels in namespace.
func NewHostStatusReconciler(c client.Client, hosts HostState, namespace string) *HostStatusReconciler {
	return &HostStatusReconciler{
		Client:    c,
		Hosts:     hosts,
		Namespace: namespace,
		changes:   make(chan event.GenericEvent, hostChangeBuffer),
	}
}

// HostChanged queues the tunnel for a status update. It never blocks, so the relay can
// call it directly; a change dropped because the queue is full is corrected by the
// periodic resync.
func (r *HostStatusReconciler) HostChanged(tunnelID string) {
	tunnel := &v1alpha1.Tunnel{ObjectMeta: metav1.ObjectMeta{Name: tunnelID, Namespace: r.Namespace}}
	select {
	case r.changes <- event.GenericEvent{Object: tunnel}:
	default:
	}
}

// SetupWithManager registers the reconciler with mgr.
func (r *HostStatusReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		Named("tunnel-host-status").
		For(&v1alpha1.Tunnel{}).
		WatchesRawSource(source.Channel(r.changes, &handler.EnqueueRequestForObject{})).
		Complete(r)
}

// Reconcile implements reconcile.Reconciler.
func (r *HostStatusReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	tunnel := &v1alpha1.Tunnel{}
	if err := r.Client.Get(ctx, req.NamespacedName, tunnel); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	instance, connected := r.Hosts.HostInstance(tunnel.Name)
	// A host admitted for an earlier Tunnel of the same name does not serve this one.
	connected = connected && instance == string(tunnel.UID)

	condition := metav1.Condition{
		Type:               v1alpha1.TunnelConditionHostConnected,
		Status:             metav1.ConditionFalse,
		Reason:             "NoHost",
		Message:            "No host is connected to the relay for this tunnel.",
		ObservedGeneration: tunnel.Generation,
	}
	if connected {
		condition.Status = metav1.ConditionTrue
		condition.Reason = "Connected"
		condition.Message = "A host serves the tunnel through the relay."
	}
	if meta.SetStatusCondition(&tunnel.Status.Conditions, condition) {
		if err := r.Client.Status().Update(ctx, tunnel); err != nil {
			if apierrors.IsConflict(err) {
				return ctrl.Result{RequeueAfter: conflictRetry}, nil
			}
			return ctrl.Result{}, err
		}
	}
	return ctrl.Result{RequeueAfter: hostStatusResync}, nil
}
