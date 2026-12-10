package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/config"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	"github.com/remote-tunnel/remote-tunnel/api/v1alpha1"
	"github.com/remote-tunnel/remote-tunnel/internal/kubeauth"
	"github.com/remote-tunnel/remote-tunnel/internal/kubestore"
	"github.com/remote-tunnel/remote-tunnel/internal/server"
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

// controllers are what the server runs against the Kubernetes API besides its store:
// the watch that drops the host of a Tunnel deleted with kubectl, and the reconciler
// that reports in each Tunnel's status whether a host is connected.
type controllers struct {
	manager    ctrl.Manager
	hostStatus *kubestore.HostStatusReconciler
	// policies reads the AccessPolicies through the manager's cache; nil when their
	// CRD is not installed.
	policies *kubestore.Policies
}

// controllers prepares the controllers. The tunnel server must exist before they
// start, and it needs the host status reconciler to report host changes to.
func (k *kubernetesSetup) controllers(logger *slog.Logger) (*controllers, error) {
	mgr, err := ctrl.NewManager(k.config, ctrl.Options{
		Scheme: k.scheme,
		Cache:  cache.Options{DefaultNamespaces: map[string]cache.Config{k.namespace: {}}},
		// The server serves its own HTTP endpoints; the manager serves none.
		Metrics:                metricsserver.Options{BindAddress: "0"},
		HealthProbeBindAddress: "0",
		// Hosts connect to one server process, so only that process knows them: the
		// server runs as a single replica and needs no leader election.
		LeaderElection: false,
	})
	if err != nil {
		return nil, fmt.Errorf("creating the controller manager: %w", err)
	}
	c := &controllers{
		manager:    mgr,
		hostStatus: kubestore.NewHostStatusReconciler(mgr.GetClient(), nil, k.namespace),
	}
	// Helm installs the CRDs of a chart but never adds new ones on upgrade, so a server
	// upgraded without applying them runs without policies rather than not at all.
	gvk := v1alpha1.GroupVersion.WithKind("AccessPolicy")
	switch _, err := mgr.GetRESTMapper().RESTMapping(gvk.GroupKind(), gvk.Version); {
	case meta.IsNoMatchError(err):
		logger.Warn("the AccessPolicy CRD is not installed: access policies are off; apply the chart's crds/ and restart the server to turn them on")
	case err != nil:
		return nil, fmt.Errorf("looking up the AccessPolicy resource: %w", err)
	default:
		c.policies = kubestore.NewPolicies(mgr.GetCache(), k.namespace, logger)
	}
	return c, nil
}

// start runs the controllers for tunnelServer until ctx is done. It returns once the
// Tunnels have been listed, or with an error if they cannot be.
func (c *controllers) start(ctx context.Context, logger *slog.Logger, tunnelServer *server.Server) error {
	c.hostStatus.Hosts = tunnelServer
	if err := c.hostStatus.SetupWithManager(c.manager); err != nil {
		return fmt.Errorf("setting up the host status controller: %w", err)
	}
	if err := kubestore.WatchDeletions(ctx, c.manager.GetCache(), tunnelServer.DisconnectHost); err != nil {
		return err
	}
	if c.policies != nil {
		// Start the informer now, so the first request finds the policies listed.
		if _, err := c.manager.GetCache().GetInformer(ctx, &v1alpha1.AccessPolicy{}); err != nil {
			return fmt.Errorf("watching AccessPolicies: %w", err)
		}
	}
	go func() {
		if err := c.manager.Start(ctx); err != nil {
			logger.Error("the Tunnel controllers stopped", "err", err)
		}
	}()
	syncCtx, cancel := context.WithTimeout(ctx, cacheSyncTimeout)
	defer cancel()
	if !c.manager.GetCache().WaitForCacheSync(syncCtx) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("the Tunnels and AccessPolicies in namespace %s could not be listed within %s; check the server's role binding there",
			c.hostStatus.Namespace, cacheSyncTimeout)
	}
	return nil
}
