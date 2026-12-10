// Package kubestore keeps the tunnel server's tunnels in Tunnel resources of one
// namespace, so they survive server restarts and can also be managed with kubectl.
//
// A tunnel's id is the resource name and its instance is the resource UID: deleting a
// Tunnel and creating another with the same name yields a new UID, which keeps tokens
// issued for the old one from opening the new one. Endpoints live in the status
// subresource, which only the server writes.
package kubestore

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"

	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/remote-tunnel/remote-tunnel/api/v1alpha1"
	"github.com/remote-tunnel/remote-tunnel/internal/management"
)

// RBAC of the tunnel server. The role is bound in the store's namespace only.
//
// +kubebuilder:rbac:groups=remote-tunnel.github.io,resources=tunnels,verbs=get;list;watch;create;update;delete
// +kubebuilder:rbac:groups=remote-tunnel.github.io,resources=tunnels/status,verbs=get;update
// +kubebuilder:rbac:groups=remote-tunnel.github.io,resources=accesspolicies,verbs=get;list;watch

// Store implements management.Store on Tunnel resources.
type Store struct {
	client    client.Client
	namespace string
}

var _ management.Store = (*Store)(nil)

// New returns a Store keeping tunnels in namespace. The client should read from the API
// server rather than a cache, so that updates see the latest version.
func New(c client.Client, namespace string) (*Store, error) {
	if namespace == "" {
		return nil, errors.New("kubestore: a namespace is required")
	}
	return &Store{client: c, namespace: namespace}, nil
}

func (s *Store) key(id string) client.ObjectKey {
	return client.ObjectKey{Namespace: s.namespace, Name: id}
}

// Create implements management.Store.
func (s *Store) Create(ctx context.Context, tunnel management.Tunnel) (management.Tunnel, error) {
	obj := &v1alpha1.Tunnel{
		ObjectMeta: metav1.ObjectMeta{Name: tunnel.ID, Namespace: s.namespace},
		Spec:       specFrom(tunnel, nil),
	}
	if err := s.client.Create(ctx, obj); err != nil {
		if apierrors.IsAlreadyExists(err) {
			return management.Tunnel{}, management.ErrExists
		}
		return management.Tunnel{}, fmt.Errorf("creating Tunnel %s/%s: %w", s.namespace, tunnel.ID, err)
	}
	return toTunnel(obj), nil
}

// Get implements management.Store.
func (s *Store) Get(ctx context.Context, id string) (management.Tunnel, error) {
	obj := &v1alpha1.Tunnel{}
	if err := s.client.Get(ctx, s.key(id), obj); err != nil {
		if apierrors.IsNotFound(err) {
			return management.Tunnel{}, management.ErrNotFound
		}
		return management.Tunnel{}, fmt.Errorf("reading Tunnel %s/%s: %w", s.namespace, id, err)
	}
	return toTunnel(obj), nil
}

// Update implements management.Store. The spec and the status are separate
// subresources, so a change to both is written in two steps; the management API never
// changes both at once. A conflicting concurrent write makes Update start over with
// the latest version.
func (s *Store) Update(ctx context.Context, id string, change func(*management.Tunnel) error) (management.Tunnel, error) {
	var updated management.Tunnel
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		obj := &v1alpha1.Tunnel{}
		if err := s.client.Get(ctx, s.key(id), obj); err != nil {
			return err
		}
		tunnel := toTunnel(obj)
		if err := change(&tunnel); err != nil {
			return changeError{err}
		}
		if spec := specFrom(tunnel, obj.Spec.Host); !equality.Semantic.DeepEqual(obj.Spec, spec) {
			obj.Spec = spec
			if err := s.client.Update(ctx, obj); err != nil {
				return err
			}
		}
		status := statusFrom(tunnel)
		// Conditions are not part of the management API's model; keep them.
		status.Conditions = obj.Status.Conditions
		if !equality.Semantic.DeepEqual(obj.Status, status) {
			obj.Status = status
			if err := s.client.Status().Update(ctx, obj); err != nil {
				return err
			}
		}
		updated = toTunnel(obj)
		return nil
	})
	var refused changeError
	switch {
	case errors.As(err, &refused):
		return management.Tunnel{}, refused.err
	case apierrors.IsNotFound(err):
		return management.Tunnel{}, management.ErrNotFound
	case err != nil:
		return management.Tunnel{}, fmt.Errorf("updating Tunnel %s/%s: %w", s.namespace, id, err)
	}
	return updated, nil
}

// changeError carries the error of an Update callback past RetryOnConflict, which
// would otherwise retry it if it happened to be a conflict.
type changeError struct{ err error }

func (e changeError) Error() string { return e.err.Error() }

// Delete implements management.Store.
func (s *Store) Delete(ctx context.Context, id string) error {
	obj := &v1alpha1.Tunnel{ObjectMeta: metav1.ObjectMeta{Name: id, Namespace: s.namespace}}
	if err := s.client.Delete(ctx, obj); err != nil {
		if apierrors.IsNotFound(err) {
			return management.ErrNotFound
		}
		return fmt.Errorf("deleting Tunnel %s/%s: %w", s.namespace, id, err)
	}
	return nil
}

// List implements management.Store.
func (s *Store) List(ctx context.Context) ([]management.Tunnel, error) {
	list := &v1alpha1.TunnelList{}
	if err := s.client.List(ctx, list, client.InNamespace(s.namespace)); err != nil {
		return nil, fmt.Errorf("listing Tunnels in %s: %w", s.namespace, err)
	}
	tunnels := make([]management.Tunnel, 0, len(list.Items))
	for i := range list.Items {
		tunnels = append(tunnels, toTunnel(&list.Items[i]))
	}
	slices.SortFunc(tunnels, func(a, b management.Tunnel) int { return cmp.Compare(a.ID, b.ID) })
	return tunnels, nil
}

// ServiceAccountUser is the user name Kubernetes authenticates a ServiceAccount token
// as.
func ServiceAccountUser(namespace, name string) string {
	return "system:serviceaccount:" + namespace + ":" + name
}

func toTunnel(obj *v1alpha1.Tunnel) management.Tunnel {
	tunnel := management.Tunnel{
		ID:          obj.Name,
		Instance:    string(obj.UID),
		Owner:       obj.Spec.Owner,
		Name:        obj.Spec.DisplayName,
		Description: obj.Spec.Description,
		Labels:      slices.Clone(obj.Spec.Labels),
		Created:     obj.CreationTimestamp.UTC(),
		// Owners are not labels, since user names need not be valid label values.
		ObjectLabels: maps.Clone(obj.Labels),
	}
	if obj.Spec.Host != nil && obj.Spec.Host.ServiceAccount != "" {
		tunnel.HostIdentity = ServiceAccountUser(obj.Namespace, obj.Spec.Host.ServiceAccount)
	}
	if len(obj.Spec.Ports) > 0 {
		tunnel.Ports = make(map[int]management.Port, len(obj.Spec.Ports))
		for _, port := range obj.Spec.Ports {
			tunnel.Ports[int(port.Port)] = management.Port{
				Number:      int(port.Port),
				Name:        port.Name,
				Description: port.Description,
				Labels:      slices.Clone(port.Labels),
				Protocol:    port.Protocol,
			}
		}
	}
	if len(obj.Status.Endpoints) > 0 {
		tunnel.Endpoints = make(map[string]management.Endpoint, len(obj.Status.Endpoints))
		for _, endpoint := range obj.Status.Endpoints {
			tunnel.Endpoints[endpoint.ID] = management.Endpoint{
				ID:             endpoint.ID,
				HostID:         endpoint.HostID,
				ConnectionMode: endpoint.ConnectionMode,
				HostPublicKeys: slices.Clone(endpoint.HostPublicKeys),
			}
		}
	}
	return tunnel
}

// specFrom builds the spec for a tunnel. The host identity is not something the
// management API sets, so the existing host stanza is kept as it is.
func specFrom(tunnel management.Tunnel, host *v1alpha1.TunnelHost) v1alpha1.TunnelSpec {
	spec := v1alpha1.TunnelSpec{
		Owner:       tunnel.Owner,
		DisplayName: tunnel.Name,
		Description: tunnel.Description,
		Labels:      slices.Clone(tunnel.Labels),
		Host:        host,
	}
	for _, number := range slices.Sorted(maps.Keys(tunnel.Ports)) {
		port := tunnel.Ports[number]
		spec.Ports = append(spec.Ports, v1alpha1.TunnelPort{
			Port:        int32(port.Number),
			Name:        port.Name,
			Description: port.Description,
			Protocol:    port.Protocol,
			Labels:      slices.Clone(port.Labels),
		})
	}
	return spec
}

func statusFrom(tunnel management.Tunnel) v1alpha1.TunnelStatus {
	var status v1alpha1.TunnelStatus
	for _, id := range slices.Sorted(maps.Keys(tunnel.Endpoints)) {
		endpoint := tunnel.Endpoints[id]
		status.Endpoints = append(status.Endpoints, v1alpha1.TunnelEndpoint{
			ID:             endpoint.ID,
			HostID:         endpoint.HostID,
			ConnectionMode: endpoint.ConnectionMode,
			HostPublicKeys: slices.Clone(endpoint.HostPublicKeys),
		})
	}
	return status
}
