// Package server assembles the tunnel server: the management API and the relay behind
// one HTTP handler, sharing a token signer and a store.
package server

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/remote-tunnel/remote-tunnel/internal/management"
	"github.com/remote-tunnel/remote-tunnel/internal/relay"
	"github.com/remote-tunnel/remote-tunnel/internal/token"
)

// Config configures a Server.
type Config struct {
	// PublicURL is the http:// or https:// base URL under which hosts and clients reach
	// this server, without a path. The relay URLs handed out in tunnel endpoints are
	// derived from it.
	PublicURL string
	// Authenticator identifies the users of the management API. Required.
	Authenticator management.Authenticator
	// SigningKey signs tunnel access tokens. Required, at least token.MinKeySize bytes.
	SigningKey []byte
	// Store defaults to an in-memory store.
	Store management.Store
	// RelayURLFromRequest hands each caller a relay URL built from the host name it used
	// to reach the server; see management.Config.RelayURLFromRequest.
	RelayURLFromRequest bool
	// ClusterID defaults to management.DefaultClusterID.
	ClusterID string
	// PingInterval is the relay's WebSocket keepalive interval. Zero selects the
	// default; a negative value disables keepalive.
	PingInterval time.Duration
	// OnHostChange, if set, is called when a tunnel's host connects or goes away; see
	// relay.Config.OnHostChange. It must not block.
	OnHostChange func(tunnelID string)
	// Logger defaults to slog.Default().
	Logger *slog.Logger
}

// Server is the assembled tunnel server.
type Server struct {
	handler http.Handler
	relay   *relay.Relay
}

// New returns a Server.
func New(cfg Config) (*Server, error) {
	relayURL, err := relayURLFor(cfg.PublicURL)
	if err != nil {
		return nil, err
	}
	if cfg.Authenticator == nil {
		return nil, errors.New("server: Config.Authenticator is required")
	}
	if cfg.Store == nil {
		cfg.Store = management.NewMemoryStore()
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	signer, err := token.NewSigner(cfg.SigningKey, strings.TrimRight(cfg.PublicURL, "/"))
	if err != nil {
		return nil, err
	}

	tunnelRelay, err := relay.New(relay.Config{
		Authorizer:   management.NewRelayAuthorizer(signer, cfg.Store),
		Logger:       cfg.Logger,
		PingInterval: cfg.PingInterval,
		OnHostChange: cfg.OnHostChange,
	})
	if err != nil {
		return nil, err
	}
	api, err := management.New(management.Config{
		Authenticator:       cfg.Authenticator,
		Store:               cfg.Store,
		Signer:              signer,
		RelayURL:            relayURL,
		RelayURLFromRequest: cfg.RelayURLFromRequest,
		ClusterID:           cfg.ClusterID,
		OnTunnelDeleted:     tunnelRelay.DisconnectHost,
		Logger:              cfg.Logger,
	})
	if err != nil {
		return nil, err
	}

	mux := http.NewServeMux()
	mux.Handle("/tunnels", api.Handler())
	mux.Handle("/tunnels/", api.Handler())
	mux.Handle("/api/v1/", tunnelRelay.Handler())
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok\n"))
	})
	return &Server{handler: mux, relay: tunnelRelay}, nil
}

// relayURLFor turns the public http(s) URL into the ws(s) URL of the relay.
func relayURLFor(publicURL string) (string, error) {
	parsed, err := url.Parse(publicURL)
	if err != nil {
		return "", fmt.Errorf("server: invalid PublicURL: %w", err)
	}
	if parsed.Host == "" || strings.Trim(parsed.Path, "/") != "" || parsed.RawQuery != "" {
		return "", fmt.Errorf("server: PublicURL must be a base URL without a path, got %q", publicURL)
	}
	switch parsed.Scheme {
	case "http":
		return "ws://" + parsed.Host, nil
	case "https":
		return "wss://" + parsed.Host, nil
	default:
		return "", fmt.Errorf("server: PublicURL must use http or https, got %q", publicURL)
	}
}

// Handler returns the handler serving both the management API and the relay.
func (s *Server) Handler() http.Handler {
	return s.handler
}

// DisconnectHost drops the host of a tunnel instance, and with it the tunnel's clients.
// Call it when a tunnel is deleted behind the management API's back, for example with
// kubectl.
func (s *Server) DisconnectHost(tunnelID, instance string) {
	s.relay.DisconnectHost(tunnelID, instance)
}

// HostInstance reports whether a host serves the tunnel, and for which instance.
func (s *Server) HostInstance(tunnelID string) (instance string, connected bool) {
	return s.relay.HostInstance(tunnelID)
}

// Close disconnects every host and client. http.Server.Shutdown does not do this: it
// leaves hijacked WebSocket connections alone.
func (s *Server) Close() {
	s.relay.Close()
}
