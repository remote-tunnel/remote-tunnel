// Command tunnel-server runs the tunnel server: the management API and the relay.
//
// It serves plain HTTP and is meant to sit behind a TLS-terminating reverse proxy or
// ingress that forwards WebSocket upgrades.
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/go-logr/logr"
	ctrllog "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/remote-tunnel/remote-tunnel/internal/management"
	"github.com/remote-tunnel/remote-tunnel/internal/server"
	"github.com/remote-tunnel/remote-tunnel/internal/token"
)

const (
	shutdownTimeout = 10 * time.Second
	minUserToken    = 16
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "tunnel-server:", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		listen         = flag.String("listen", ":8080", "address to listen on")
		publicURL      = flag.String("public-url", "", "base URL under which hosts and clients reach this server, e.g. https://tunnel.example.com (required)")
		usersFile      = flag.String("users-file", "", "JSON file with the users allowed to manage tunnels")
		signingKeyFile = flag.String("signing-key-file", "", "file with the base64-encoded key that signs tunnel access tokens; a random key is used when empty")
		clusterID      = flag.String("cluster-id", management.DefaultClusterID, "cluster id reported to clients")
		relayFromHost  = flag.Bool("relay-url-from-request", false, "build the relay URL handed to each caller from the host name it used, for servers reached under several names (e.g. in-cluster and through a port forward)")
		debug          = flag.Bool("debug", false, "enable debug logging")

		storeKind     = flag.String("store", "memory", "where tunnels are kept: memory, or kubernetes for Tunnel resources")
		namespace     = flag.String("namespace", "", "namespace of the Tunnel resources with -store kubernetes; defaults to the server pod's namespace")
		tokenAudience = flag.String("token-review-audience", "", "also accept Kubernetes tokens issued for this audience, checked with the TokenReview API, e.g. remote-tunnel")
	)
	flag.Parse()
	if *publicURL == "" {
		flag.Usage()
		return errors.New("-public-url is required")
	}
	if *usersFile == "" && *tokenAudience == "" {
		flag.Usage()
		return errors.New("-users-file or -token-review-audience is required, or no one could sign in")
	}

	level := slog.LevelInfo
	if *debug {
		level = slog.LevelDebug
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	ctrllog.SetLogger(logr.FromSlogHandler(logger.Handler()))

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var authenticators management.Authenticators
	users := management.StaticTokens{}
	if *usersFile != "" {
		var err error
		if users, err = loadUsers(*usersFile); err != nil {
			return err
		}
		authenticators = append(authenticators, users)
	}
	signingKey, err := loadSigningKey(*signingKeyFile, logger)
	if err != nil {
		return err
	}

	var store management.Store
	var kube *kubernetesSetup
	var tunnelControllers *controllers
	if *storeKind == "kubernetes" || *tokenAudience != "" {
		if kube, err = newKubernetesSetup(*namespace); err != nil {
			return err
		}
	}
	switch *storeKind {
	case "memory":
	case "kubernetes":
		if store, err = kube.store(); err != nil {
			return err
		}
		if tunnelControllers, err = kube.controllers(); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unknown -store %q: use memory or kubernetes", *storeKind)
	}
	if *tokenAudience != "" {
		review, err := kube.tokenReview(*tokenAudience)
		if err != nil {
			return err
		}
		authenticators = append(authenticators, review)
	}

	var onHostChange func(string)
	if tunnelControllers != nil {
		onHostChange = tunnelControllers.hostStatus.HostChanged
	}
	tunnelServer, err := server.New(server.Config{
		PublicURL:     *publicURL,
		Authenticator: authenticators,
		SigningKey:    signingKey,
		Store:         store,
		ClusterID:     *clusterID,
		OnHostChange:  onHostChange,

		RelayURLFromRequest: *relayFromHost,
		Logger:              logger,
	})
	if err != nil {
		return err
	}
	if tunnelControllers != nil {
		if err := tunnelControllers.start(ctx, logger, tunnelServer); err != nil {
			return err
		}
	}

	httpServer := &http.Server{
		Addr:              *listen,
		Handler:           tunnelServer.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- httpServer.ListenAndServe() }()
	logger.Info("tunnel server listening", "listen", *listen, "public-url", *publicURL,
		"users", len(users), "store", *storeKind, "token-review-audience", *tokenAudience)

	select {
	case err := <-serveErr:
		return err
	case <-ctx.Done():
	}
	logger.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	// Relay connections are hijacked, so Shutdown would wait for nothing and leave them
	// open. Close them explicitly.
	tunnelServer.Close()
	return httpServer.Shutdown(shutdownCtx)
}

// loadUsers reads the users file:
//
//	{"users": [{"name": "alice", "token": "<secret>"}]}
//
// The tokens are bearer credentials for the management API. Keep the file out of
// version control and readable only by the server.
func loadUsers(path string) (management.StaticTokens, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading the users file: %w", err)
	}
	var file struct {
		Users []struct {
			Name  string `json:"name"`
			Token string `json:"token"`
		} `json:"users"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		return nil, fmt.Errorf("parsing the users file %s: %w", path, err)
	}
	users := make(management.StaticTokens, len(file.Users))
	for i, user := range file.Users {
		if user.Name == "" {
			return nil, fmt.Errorf("users file %s: entry %d has no name", path, i)
		}
		if len(user.Token) < minUserToken {
			return nil, fmt.Errorf("users file %s: the token of %q is shorter than %d characters", path, user.Name, minUserToken)
		}
		if _, duplicate := users[user.Token]; duplicate {
			return nil, fmt.Errorf("users file %s: the token of %q is used by another entry", path, user.Name)
		}
		users[user.Token] = user.Name
	}
	if len(users) == 0 {
		return nil, fmt.Errorf("users file %s defines no users", path)
	}
	return users, nil
}

// loadSigningKey reads the token signing key, or generates one that lasts until the
// process exits.
func loadSigningKey(path string, logger *slog.Logger) ([]byte, error) {
	if path == "" {
		key := make([]byte, token.MinKeySize)
		if _, err := rand.Read(key); err != nil {
			return nil, err
		}
		logger.Warn("no -signing-key-file given: using a random key, so issued tunnel access tokens stop working when the server restarts")
		return key, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading the signing key file: %w", err)
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
	if err != nil {
		return nil, fmt.Errorf("signing key file %s: not valid base64: %w", path, err)
	}
	if len(key) < token.MinKeySize {
		return nil, fmt.Errorf("signing key file %s: the key must be at least %d bytes, got %d", path, token.MinKeySize, len(key))
	}
	return key, nil
}
