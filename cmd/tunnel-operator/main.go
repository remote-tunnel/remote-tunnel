// Command tunnel-operator runs the Workspace controller: for every Workspace it creates
// a development pod with the tunnel agent, the ServiceAccount the agent authenticates
// as, the Tunnel it serves and the workspace's storage.
package main

import (
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"strings"

	"github.com/go-logr/logr"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	"github.com/remote-tunnel/remote-tunnel/api/v1alpha1"
	"github.com/remote-tunnel/remote-tunnel/internal/controller"
)

// namespaceFile holds the namespace of the pod a process runs in.
const namespaceFile = "/var/run/secrets/kubernetes.io/serviceaccount/namespace"

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "tunnel-operator:", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		namespace     = flag.String("namespace", "", "namespace of the Workspaces, which must be the tunnel server's; defaults to the operator pod's namespace")
		serverURL     = flag.String("server-url", "", "base URL of the tunnel server as seen from workspace pods, e.g. http://tunnel-server.remote-tunnel.svc:8080 (required)")
		publicURL     = flag.String("public-url", "", "base URL under which editors reach the tunnel server, e.g. https://tunnel.example.com; when set, each Workspace's status.uri names it")
		agentImage    = flag.String("agent-image", "", "image holding the tunnel agent, which an init container copies into each workspace pod (required)")
		agentCommand  = flag.String("agent-command", "/tunnel-agent", "path of the tunnel agent in -agent-image")
		agentHostPath = flag.String("agent-host-path", "", "for development clusters without an agent image: a node directory mounted read-only into the init container at the same path; point -agent-command into it")
		tokenAudience = flag.String("token-audience", "remote-tunnel", "audience of the ServiceAccount tokens agents present, the tunnel server's -token-review-audience")
		leaderElect   = flag.Bool("leader-elect", false, "elect a leader, for running more than one replica")
		metricsAddr   = flag.String("metrics-bind-address", "0", "address of the metrics endpoint; 0 disables it")
		probeAddr     = flag.String("health-probe-bind-address", ":8081", "address of the health and readiness probes")
		debug         = flag.Bool("debug", false, "enable debug logging")
	)
	flag.Parse()
	if *serverURL == "" || *agentImage == "" {
		flag.Usage()
		return errors.New("-server-url and -agent-image are required")
	}
	if *publicURL != "" {
		if err := checkPublicURL(*publicURL); err != nil {
			return err
		}
	}

	level := slog.LevelInfo
	if *debug {
		level = slog.LevelDebug
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	ctrl.SetLogger(logr.FromSlogHandler(logger.Handler()))

	if *namespace == "" {
		data, err := os.ReadFile(namespaceFile)
		if err != nil {
			return fmt.Errorf("no -namespace given and not running in a pod: %w", err)
		}
		*namespace = strings.TrimSpace(string(data))
	}

	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		return fmt.Errorf("registering the Kubernetes types: %w", err)
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		return fmt.Errorf("registering the remote-tunnel types: %w", err)
	}
	cfg, err := ctrl.GetConfig()
	if err != nil {
		return fmt.Errorf("loading the Kubernetes client configuration: %w", err)
	}
	mgr, err := ctrl.NewManager(cfg, ctrl.Options{
		Scheme:                  scheme,
		Cache:                   cache.Options{DefaultNamespaces: map[string]cache.Config{*namespace: {}}},
		Metrics:                 metricsserver.Options{BindAddress: *metricsAddr},
		HealthProbeBindAddress:  *probeAddr,
		LeaderElection:          *leaderElect,
		LeaderElectionID:        "tunnel-operator.remote-tunnel.github.io",
		LeaderElectionNamespace: *namespace,
	})
	if err != nil {
		return fmt.Errorf("creating the controller manager: %w", err)
	}
	reconciler := &controller.WorkspaceReconciler{
		Client:    mgr.GetClient(),
		Scheme:    mgr.GetScheme(),
		PublicURL: *publicURL,
		Agent: controller.AgentConfig{
			ServerURL:     *serverURL,
			Image:         *agentImage,
			Command:       []string{*agentCommand},
			HostPath:      *agentHostPath,
			TokenAudience: *tokenAudience,
		},
	}
	// Helm installs the CRDs of a chart but never adds new ones on upgrade, so an
	// operator upgraded without applying them runs, without spec.access.
	gvk := v1alpha1.GroupVersion.WithKind("AccessPolicy")
	switch _, err := mgr.GetRESTMapper().RESTMapping(gvk.GroupKind(), gvk.Version); {
	case meta.IsNoMatchError(err):
		logger.Warn("the AccessPolicy CRD is not installed: spec.access of Workspaces is not applied; apply the chart's crds/ and restart the operator")
	case err != nil:
		return fmt.Errorf("looking up the AccessPolicy resource: %w", err)
	default:
		reconciler.AccessPolicies = true
	}
	if err := reconciler.SetupWithManager(mgr); err != nil {
		return fmt.Errorf("setting up the Workspace controller: %w", err)
	}
	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		return fmt.Errorf("adding the health check: %w", err)
	}
	if err := mgr.AddReadyzCheck("readyz", healthz.Ping); err != nil {
		return fmt.Errorf("adding the readiness check: %w", err)
	}

	logger.Info("tunnel operator starting", "namespace", *namespace, "server-url", *serverURL, "agent-image", *agentImage)
	if err := mgr.Start(ctrl.SetupSignalHandler()); err != nil {
		return fmt.Errorf("running the controller manager: %w", err)
	}
	return nil
}

// checkPublicURL accepts what the editor extension accepts as a server URL in a link.
func checkPublicURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("-public-url: %w", err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("-public-url %q: want an http or https URL with a host", raw)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("-public-url %q: no credentials, query or fragment allowed", raw)
	}
	return nil
}
