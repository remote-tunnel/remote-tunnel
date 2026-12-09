// Package relay implements the data plane of the tunnel server: the WebSocket endpoints
// that hosts and clients connect to, speaking the Dev Tunnels V1 relay protocol.
//
// A host connects with the "tunnel-relay-host" subprotocol and runs an unencrypted SSH
// session (package plainssh) with the relay. For every client that connects with the
// "tunnel-relay-client" subprotocol, the relay opens a "client-ssh-session-stream"
// channel to the host and copies bytes between the client's WebSocket and that channel.
// The client then runs its own end-to-end encrypted SSH session with the host through
// this pipe; the relay never sees its contents.
//
// The relay URIs are handed to hosts and clients by the management API, so the paths
// below are this server's own choice rather than part of the protocol.
package relay

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"github.com/remote-tunnel/remote-tunnel/internal/plainssh"
	"github.com/remote-tunnel/remote-tunnel/internal/wsstream"
)

const (
	// HostSubprotocol and ClientSubprotocol are the Dev Tunnels V1 WebSocket subprotocols.
	HostSubprotocol   = "tunnel-relay-host"
	ClientSubprotocol = "tunnel-relay-client"

	// ClientStreamChannelType is the channel the relay opens to the host per client.
	ClientStreamChannelType = "client-ssh-session-stream"

	// HostIDHeader identifies the host process. A reconnecting host sends the same value.
	HostIDHeader = "X-Tunnels-Host-Process-Id"

	// HostPathPrefix and ClientPathPrefix are followed by the tunnel id.
	HostPathPrefix   = "/api/v1/Host/Connect/"
	ClientPathPrefix = "/api/v1/Client/Connect/"

	defaultHandshakeTimeout = 15 * time.Second
	// How long the host gets to finish a client stream after the client went away.
	clientDrainTimeout = 10 * time.Second
)

// Scope is the tunnel access scope a connection needs.
type Scope string

const (
	ScopeHost    Scope = "host"
	ScopeConnect Scope = "connect"
)

// Errors an Authorizer returns to select the HTTP status of a refused connection.
// Any other error is reported as 500.
var (
	ErrUnauthorized = errors.New("relay: unauthorized")
	ErrForbidden    = errors.New("relay: forbidden")
	ErrNotFound     = errors.New("relay: tunnel not found")
)

// Authorizer decides whether a request may use a tunnel with the given scope. It returns
// the instance of the tunnel the credentials were issued for, which tells a tunnel
// apart from an earlier one with the same id.
type Authorizer interface {
	Authorize(r *http.Request, tunnelID string, scope Scope) (instance string, err error)
}

// AccessToken extracts the token from an "Authorization: tunnel <token>" header, the
// form the Dev Tunnels SDKs use for relay connections.
func AccessToken(r *http.Request) (string, bool) {
	scheme, token, found := strings.Cut(r.Header.Get("Authorization"), " ")
	if !found || !strings.EqualFold(scheme, "tunnel") {
		return "", false
	}
	token = strings.TrimSpace(token)
	return token, token != ""
}

// Config configures a Relay.
type Config struct {
	// Authorizer is required.
	Authorizer Authorizer
	// Logger defaults to slog.Default().
	Logger *slog.Logger
	// PingInterval is the WebSocket keepalive interval. Zero selects
	// wsstream.DefaultPingInterval; a negative value disables keepalive.
	PingInterval time.Duration
	// HandshakeTimeout bounds the SSH handshake with a host and the opening of a client
	// stream. Zero selects a default.
	HandshakeTimeout time.Duration
	// OnHostChange, if set, is called after a tunnel's host connected or went away. It
	// runs on the connection's goroutine and must not block; call HostInstance for the
	// current state.
	OnHostChange func(tunnelID string)
}

// Relay tracks connected hosts and pipes clients to them. It is safe for concurrent use.
type Relay struct {
	cfg Config
	log *slog.Logger

	mu     sync.Mutex
	hosts  map[string]*host
	closed bool
}

type host struct {
	id       string // value of HostIDHeader, may be empty
	instance string // the tunnel instance the host was admitted for
	session  *plainssh.Session
}

// New returns a Relay.
func New(cfg Config) (*Relay, error) {
	if cfg.Authorizer == nil {
		return nil, errors.New("relay: Config.Authorizer is required")
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.PingInterval == 0 {
		cfg.PingInterval = wsstream.DefaultPingInterval
	}
	if cfg.HandshakeTimeout <= 0 {
		cfg.HandshakeTimeout = defaultHandshakeTimeout
	}
	return &Relay{cfg: cfg, log: cfg.Logger, hosts: make(map[string]*host)}, nil
}

// Handler returns the HTTP handler serving the host and client endpoints.
func (r *Relay) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+HostPathPrefix+"{tunnelID}", r.handleHost)
	mux.HandleFunc("GET "+ClientPathPrefix+"{tunnelID}", r.handleClient)
	return mux
}

// Close disconnects every host, which in turn ends every client stream, and refuses
// new connections.
func (r *Relay) Close() {
	r.mu.Lock()
	r.closed = true
	hosts := r.hosts
	r.hosts = make(map[string]*host)
	r.mu.Unlock()
	for _, h := range hosts {
		h.session.Close()
	}
}

// DisconnectHost drops the host connection of a tunnel, if there is one, which also
// ends its client streams. It is used when a tunnel is deleted. With a non-empty
// instance, only a host admitted for that instance of the tunnel is dropped, so a late
// notice about a deleted tunnel spares the host of a new one with the same id.
func (r *Relay) DisconnectHost(tunnelID, instance string) {
	r.mu.Lock()
	current := r.hosts[tunnelID]
	if current == nil || (instance != "" && current.instance != instance) {
		r.mu.Unlock()
		return
	}
	delete(r.hosts, tunnelID)
	r.mu.Unlock()
	current.session.Close()
	r.notify(tunnelID)
}

// HostInstance reports whether a host is connected for the tunnel, and the tunnel
// instance it was admitted for.
func (r *Relay) HostInstance(tunnelID string) (instance string, connected bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	current := r.hosts[tunnelID]
	if current == nil || current.session.Err() != nil {
		return "", false
	}
	return current.instance, true
}

func (r *Relay) notify(tunnelID string) {
	if r.cfg.OnHostChange != nil {
		r.cfg.OnHostChange(tunnelID)
	}
}

var tunnelIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// admit runs the checks shared by both endpoints. It writes the error response itself
// and reports whether the request may proceed.
func (r *Relay) admit(w http.ResponseWriter, req *http.Request, scope Scope, subprotocol string) (tunnelID, instance string, ok bool) {
	tunnelID = req.PathValue("tunnelID")
	if !tunnelIDPattern.MatchString(tunnelID) {
		http.Error(w, "invalid tunnel id", http.StatusBadRequest)
		return "", "", false
	}
	instance, err := r.cfg.Authorizer.Authorize(req, tunnelID, scope)
	if err != nil {
		switch {
		case errors.Is(err, ErrUnauthorized):
			http.Error(w, "unauthorized", http.StatusUnauthorized)
		case errors.Is(err, ErrForbidden):
			http.Error(w, "forbidden", http.StatusForbidden)
		case errors.Is(err, ErrNotFound):
			http.Error(w, "tunnel not found", http.StatusNotFound)
		default:
			r.log.Error("authorization failed", "tunnel", tunnelID, "scope", string(scope), "err", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
		}
		return "", "", false
	}
	if !offersSubprotocol(req, subprotocol) {
		http.Error(w, "the "+subprotocol+" WebSocket subprotocol is required", http.StatusBadRequest)
		return "", "", false
	}
	return tunnelID, instance, true
}

func offersSubprotocol(req *http.Request, want string) bool {
	for _, offered := range websocket.Subprotocols(req) {
		if offered == want {
			return true
		}
	}
	return false
}

func (r *Relay) upgrade(w http.ResponseWriter, req *http.Request, subprotocol string) (*wsstream.Stream, error) {
	// The default CheckOrigin refuses cross-origin browser requests, which is what we
	// want until a web client exists. SDK clients send no Origin header.
	upgrader := websocket.Upgrader{
		Subprotocols:     []string{subprotocol},
		HandshakeTimeout: r.cfg.HandshakeTimeout,
	}
	conn, err := upgrader.Upgrade(w, req, nil)
	if err != nil {
		// Upgrade has already written the error response.
		return nil, err
	}
	return wsstream.New(conn, r.cfg.PingInterval), nil
}

// conflicts reports whether a new host connection must be refused because a different
// host process already serves the tunnel. A host that sends no id, or the same id as
// the current one, is treated as a reconnect and replaces it.
func conflicts(current *host, newID string) bool {
	if current == nil || current.session.Err() != nil {
		return false
	}
	return current.id != "" && newID != "" && current.id != newID
}

func (r *Relay) handleHost(w http.ResponseWriter, req *http.Request) {
	tunnelID, instance, ok := r.admit(w, req, ScopeHost, HostSubprotocol)
	if !ok {
		return
	}
	hostID := req.Header.Get(HostIDHeader)
	log := r.log.With("tunnel", tunnelID, "remote", req.RemoteAddr)

	r.mu.Lock()
	closed, conflict := r.closed, conflicts(r.hosts[tunnelID], hostID)
	r.mu.Unlock()
	if closed {
		http.Error(w, "relay is shutting down", http.StatusServiceUnavailable)
		return
	}
	if conflict {
		http.Error(w, "the tunnel already has a host connection", http.StatusConflict)
		return
	}

	stream, err := r.upgrade(w, req, HostSubprotocol)
	if err != nil {
		log.Warn("host upgrade failed", "err", err)
		return
	}
	ctx, cancel := context.WithTimeout(req.Context(), r.cfg.HandshakeTimeout)
	session, err := plainssh.Handshake(ctx, stream, plainssh.Config{Role: plainssh.RoleServer})
	cancel()
	if err != nil {
		log.Warn("host handshake failed", "err", err)
		return
	}

	current := &host{id: hostID, instance: instance, session: session}
	r.mu.Lock()
	if r.closed || conflicts(r.hosts[tunnelID], hostID) {
		// Lost a race with a shutdown or with another host while handshaking.
		r.mu.Unlock()
		session.Close()
		return
	}
	previous := r.hosts[tunnelID]
	r.hosts[tunnelID] = current
	r.mu.Unlock()
	if previous != nil {
		previous.session.Close()
	}
	log.Info("host connected", "ident", session.PeerIdent(), "replaced", previous != nil)
	r.notify(tunnelID)

	// A V1 host never opens channels towards the relay. Refuse any that arrive instead
	// of leaving them pending.
	go func() {
		for {
			nc, err := session.Accept(context.Background())
			if err != nil {
				return
			}
			_ = nc.Reject(plainssh.Prohibited, "the relay does not accept channels from hosts")
		}
	}()

	<-session.Done()
	r.mu.Lock()
	wasCurrent := r.hosts[tunnelID] == current
	if wasCurrent {
		delete(r.hosts, tunnelID)
	}
	r.mu.Unlock()
	log.Info("host disconnected", "err", session.Err())
	if wasCurrent {
		r.notify(tunnelID)
	}
}

func (r *Relay) handleClient(w http.ResponseWriter, req *http.Request) {
	tunnelID, _, ok := r.admit(w, req, ScopeConnect, ClientSubprotocol)
	if !ok {
		return
	}
	log := r.log.With("tunnel", tunnelID, "remote", req.RemoteAddr)

	r.mu.Lock()
	current := r.hosts[tunnelID]
	r.mu.Unlock()
	if current == nil || current.session.Err() != nil {
		// The protocol does not say what a relay answers here. 502 is what the SDKs
		// treat as transient, so a client retries across a host reconnect.
		http.Error(w, "the tunnel host is not connected", http.StatusBadGateway)
		return
	}

	stream, err := r.upgrade(w, req, ClientSubprotocol)
	if err != nil {
		log.Warn("client upgrade failed", "err", err)
		return
	}
	defer stream.Close()

	ctx, cancel := context.WithTimeout(req.Context(), r.cfg.HandshakeTimeout)
	channel, err := current.session.OpenChannel(ctx, ClientStreamChannelType, nil)
	cancel()
	if err != nil {
		log.Warn("opening the client stream on the host failed", "err", err)
		_ = stream.CloseWithStatus(websocket.CloseTryAgainLater, "the tunnel host did not accept the connection")
		return
	}
	defer channel.Close()
	log.Debug("client connected")

	err = pipe(stream, channel)
	log.Debug("client disconnected", "err", err)
}

// pipe copies bytes both ways between a client WebSocket and its channel on the host
// until either side is done. It returns the error that ended the client side, if any.
func pipe(stream *wsstream.Stream, channel *plainssh.Channel) error {
	clientDone := make(chan error, 1)
	hostDone := make(chan error, 1)
	go func() {
		_, err := io.Copy(channel, stream)
		clientDone <- err
	}()
	go func() {
		_, err := io.Copy(stream, channel)
		hostDone <- err
	}()

	select {
	case err := <-clientDone:
		// The client went away. Tell the host, then give it a moment to flush and close
		// its side before tearing the channel down.
		_ = channel.CloseWrite()
		select {
		case <-hostDone:
		case <-time.After(clientDrainTimeout):
		}
		if err != nil {
			return fmt.Errorf("client stream: %w", err)
		}
		return nil
	case err := <-hostDone:
		// The host closed the channel. A WebSocket has no half-close, so end the client
		// connection now; the deferred closes in the caller unblock the other copy.
		_ = stream.CloseWithStatus(websocket.CloseNormalClosure, "")
		if err != nil {
			return fmt.Errorf("host channel: %w", err)
		}
		return nil
	}
}
