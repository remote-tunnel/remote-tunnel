// Package server assembles the tunnel server: the management API and the relay behind
// one HTTP handler, sharing a token signer and a store.
package server

import (
	"encoding/json"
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
	// Policies, if set, grant users access to tunnels they do not own; see
	// management.Config.Policies.
	Policies management.PolicySource
	// RestrictCreate lets only users a policy allows create tunnels.
	RestrictCreate bool
	// OIDC, if set, is published at /.well-known/remote-tunnel so clients know how to
	// sign in. The Authenticator must accept the provider's ID tokens.
	OIDC *OIDCSettings
	// Logger defaults to slog.Default().
	Logger *slog.Logger
}

// OIDCSettings are the public sign-in settings of an OpenID Connect provider.
type OIDCSettings struct {
	Issuer   string   `json:"issuer"`
	ClientID string   `json:"clientId"`
	Scopes   []string `json:"scopes"`
}

// WellKnownPath serves the settings clients need before signing in. It is outside
// /api/v1/, which belongs to the relay.
const WellKnownPath = "/.well-known/remote-tunnel"

// wellKnown is the document at WellKnownPath. Clients ignore fields they do not know,
// so more server features can be described here later.
type wellKnown struct {
	OIDC *OIDCSettings `json:"oidc,omitempty"`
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
	if cfg.OIDC != nil && (cfg.OIDC.Issuer == "" || cfg.OIDC.ClientID == "") {
		return nil, errors.New("server: Config.OIDC needs an issuer and a client ID")
	}
	discovery, err := json.Marshal(wellKnown{OIDC: cfg.OIDC})
	if err != nil {
		return nil, err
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
		Policies:            cfg.Policies,
		RestrictCreate:      cfg.RestrictCreate,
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
	mux.HandleFunc("GET "+WellKnownPath, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-cache")
		_, _ = w.Write(discovery)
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
