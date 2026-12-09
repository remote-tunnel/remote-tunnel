package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/config"

	"github.com/remote-tunnel/remote-tunnel/api/v1alpha1"
	"github.com/remote-tunnel/remote-tunnel/internal/kubeauth"
	"github.com/remote-tunnel/remote-tunnel/internal/kubestore"
)

// namespaceFile holds the namespace of the pod a process runs in.
const namespaceFile = "/var/run/secrets/kubernetes.io/serviceaccount/namespace"

// cacheSyncTimeout bounds the wait for the first list of Tunnels, which never completes
// if the server may not list or watch them.
const cacheSyncTimeout = time.Minute

// kubernetesSetup holds what the server needs to talk to the Kubernetes API: the
// in-cluster configuration, or the current kubeconfig context when run outside.
type kubernetesSetup struct {
	config    *rest.Config
	scheme    *runtime.Scheme
	namespace string
}

func newKubernetesSetup(namespace string) (*kubernetesSetup, error) {
	cfg, err := config.GetConfig()
	if err != nil {
		return nil, fmt.Errorf("loading the Kubernetes client configuration: %w", err)
	}
	if namespace == "" {
		data, err := os.ReadFile(namespaceFile)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("reading the pod namespace: %w", err)
		}
		namespace = strings.TrimSpace(string(data))
	}
	scheme := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		return nil, fmt.Errorf("registering the Tunnel types: %w", err)
	}
	return &kubernetesSetup{config: cfg, scheme: scheme, namespace: namespace}, nil
}

func (k *kubernetesSetup) store() (*kubestore.Store, error) {
	if k.namespace == "" {
		return nil, errors.New("-store kubernetes needs -namespace when not running in a pod")
	}
	// Reads go to the API server, not a cache, so updates always start from the latest
	// version.
	c, err := client.New(k.config, client.Options{Scheme: k.scheme})
	if err != nil {
		return nil, fmt.Errorf("creating the Kubernetes client: %w", err)
	}
	return kubestore.New(c, k.namespace)
}

func (k *kubernetesSetup) tokenReview(audience string) (*kubeauth.TokenReview, error) {
	clientset, err := kubernetes.NewForConfig(k.config)
	if err != nil {
		return nil, fmt.Errorf("creating the Kubernetes clientset: %w", err)
	}
	return kubeauth.NewTokenReview(clientset.AuthenticationV1().TokenReviews(), audience)
}

// watchDeletions starts a cache of the namespace's Tunnels and calls onDeleted for each
// one deleted, until ctx is done.
func (k *kubernetesSetup) watchDeletions(ctx context.Context, logger *slog.Logger, onDeleted func(id string)) error {
	tunnels, err := cache.New(k.config, cache.Options{
		Scheme:            k.scheme,
		DefaultNamespaces: map[string]cache.Config{k.namespace: {}},
	})
	if err != nil {
		return fmt.Errorf("creating the Tunnel cache: %w", err)
	}
	if err := kubestore.WatchDeletions(ctx, tunnels, onDeleted); err != nil {
		return err
	}
	go func() {
		if err := tunnels.Start(ctx); err != nil {
			logger.Error("the Tunnel cache stopped", "err", err)
		}
	}()
	syncCtx, cancel := context.WithTimeout(ctx, cacheSyncTimeout)
	defer cancel()
	if !tunnels.WaitForCacheSync(syncCtx) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("the Tunnels in namespace %s could not be listed within %s; check the server's role binding there", k.namespace, cacheSyncTimeout)
	}
	return nil
}
