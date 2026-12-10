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

	"github.com/remote-tunnel/remote-tunnel/internal/accesspolicy"
	"github.com/remote-tunnel/remote-tunnel/internal/management"
	"github.com/remote-tunnel/remote-tunnel/internal/oidcauth"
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
		defaultCreate = flag.Bool("default-create", true, "let every authenticated user create tunnels; when false, only users an access policy allows to")
		policyFile    = flag.String("access-policy-file", "", "YAML file of AccessPolicy resources granting access to others' tunnels, with -store memory (with -store kubernetes, the namespace's AccessPolicy resources are used)")

		oidc oidcFlags
	)
	flag.StringVar(&oidc.issuerURL, "oidc-issuer-url", "", "also accept ID tokens of this OpenID Connect issuer, e.g. https://dex.example.com")
	flag.StringVar(&oidc.clientID, "oidc-client-id", "", "client ID that must be in the audience of ID tokens (required with -oidc-issuer-url)")
	flag.StringVar(&oidc.usernameClaim, "oidc-username-claim", oidcauth.DefaultUsernameClaim, "ID token claim that names the user; with email, email_verified must be true")
	flag.StringVar(&oidc.groupsClaim, "oidc-groups-claim", "", "ID token claim with the user's groups")
	flag.StringVar(&oidc.requiredGroups, "oidc-required-groups", "", "comma-separated groups; OIDC users must be in one of them (needs -oidc-groups-claim)")
	flag.StringVar(&oidc.caFile, "oidc-ca-file", "", "PEM bundle of CAs to trust for the issuer, besides the system roots")
	flag.StringVar(&oidc.scopes, "oidc-scopes", defaultOIDCScopes, "comma-separated scopes clients request when signing in")
	flag.Parse()
	if *publicURL == "" {
		flag.Usage()
		return errors.New("-public-url is required")
	}
	if *usersFile == "" && *tokenAudience == "" && oidc.issuerURL == "" {
		flag.Usage()
		return errors.New("-users-file, -token-review-audience or -oidc-issuer-url is required, or no one could sign in")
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
	// OIDC goes first: it only looks at JWTs of its issuer and leaves ServiceAccount
	// tokens to TokenReview without contacting anyone.
	oidcAuthenticator, oidcSettings, err := oidc.setup(logger)
	if err != nil {
		return err
	}
	if oidcAuthenticator != nil {
		authenticators = append(authenticators, oidcAuthenticator)
		// An unreachable issuer must not keep static users and agents out, so the
		// server starts at once and OIDC sign-ins work once the issuer answers.
		go func() { _ = oidcAuthenticator.Run(ctx) }()
	}
	users := management.StaticTokens{}
	if *usersFile != "" {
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
	var policies management.PolicySource
	switch *storeKind {
	case "memory":
		if *policyFile != "" {
			if policies, err = accesspolicy.LoadFile(*policyFile); err != nil {
				return err
			}
		}
	case "kubernetes":
		if *policyFile != "" {
			return errors.New("-access-policy-file is for -store memory: with -store kubernetes, create AccessPolicy resources")
		}
		if store, err = kube.store(); err != nil {
			return err
		}
		if tunnelControllers, err = kube.controllers(logger); err != nil {
			return err
		}
		if tunnelControllers.policies != nil {
			policies = tunnelControllers.policies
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

	if !*defaultCreate && policies == nil {
		logger.Warn("-default-create=false without access policies: no one can create tunnels")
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
		OIDC:          oidcSettings,

		Policies:       policies,
		RestrictCreate: !*defaultCreate,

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
		"users", len(users), "store", *storeKind, "token-review-audience", *tokenAudience, "oidc-issuer-url", oidc.issuerURL)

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
//	{"users": [{"name": "alice", "token": "<secret>", "groups": ["dev"]}]}
//
// Groups are optional. The tokens are bearer credentials for the management API. Keep
// the file out of version control and readable only by the server.
func loadUsers(path string) (management.StaticTokens, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading the users file: %w", err)
	}
	var file struct {
		Users []struct {
			Name   string   `json:"name"`
			Token  string   `json:"token"`
			Groups []string `json:"groups"`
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
		if reserved := management.ReservedName(user.Name, user.Groups); reserved != "" {
			return nil, fmt.Errorf("users file %s: %q of %q starts with %q, which is reserved for Kubernetes", path, reserved, user.Name, management.ReservedPrefix)
		}
		if len(user.Token) < minUserToken {
			return nil, fmt.Errorf("users file %s: the token of %q is shorter than %d characters", path, user.Name, minUserToken)
		}
		if _, duplicate := users[user.Token]; duplicate {
			return nil, fmt.Errorf("users file %s: the token of %q is used by another entry", path, user.Name)
		}
		users[user.Token] = management.UserInfo{Name: user.Name, Groups: user.Groups}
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
