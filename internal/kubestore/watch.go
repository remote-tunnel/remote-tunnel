package kubestore

import (
	"context"
	"fmt"

	toolscache "k8s.io/client-go/tools/cache"
	"sigs.k8s.io/controller-runtime/pkg/cache"

	"github.com/remote-tunnel/remote-tunnel/api/v1alpha1"
)

// WatchDeletions calls onDeleted with the id and instance (UID) of every Tunnel deleted
// from the cache's namespace, however it was deleted: through the management API or
// with kubectl. The server uses it to drop the host of a deleted tunnel. The cache must
// be started for events to arrive.
func WatchDeletions(ctx context.Context, c cache.Cache, onDeleted func(id, instance string)) error {
	informer, err := c.GetInformer(ctx, &v1alpha1.Tunnel{})
	if err != nil {
		return fmt.Errorf("watching Tunnels: %w", err)
	}
	_, err = informer.AddEventHandler(toolscache.ResourceEventHandlerFuncs{
		DeleteFunc: func(obj any) {
			if tunnel, ok := deletedTunnel(obj); ok {
				onDeleted(tunnel.Name, string(tunnel.UID))
			}
		},
	})
	if err != nil {
		return fmt.Errorf("watching Tunnels: %w", err)
	}
	return nil
}

// deletedTunnel returns the Tunnel of a delete event. A deletion missed while the watch
// was down arrives as a tombstone wrapping the last known state.
func deletedTunnel(obj any) (*v1alpha1.Tunnel, bool) {
	if tombstone, ok := obj.(toolscache.DeletedFinalStateUnknown); ok {
		obj = tombstone.Obj
	}
	tunnel, ok := obj.(*v1alpha1.Tunnel)
	return tunnel, ok
}
