// Package agent implements the tunnel host: the process that runs next to the code,
// connects out to the tunnel server and serves the clients the relay sends its way.
//
// It follows the Dev Tunnels V1 host behavior. The host registers an endpoint carrying
// its public key, connects to the relay and accepts one "client-ssh-session-stream"
// channel per client. On each of those it runs an SSH server session that is encrypted
// end to end, so the relay cannot read it. In that session the host announces its ports
// with "tcpip-forward" requests and the client opens a "forwarded-tcpip" channel per
// connection, which the host pipes to the local port.
package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	mathrand "math/rand/v2"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/crypto/ssh"

	"github.com/remote-tunnel/remote-tunnel/internal/controlproto"
	"github.com/remote-tunnel/remote-tunnel/internal/mgmtclient"
	"github.com/remote-tunnel/remote-tunnel/internal/plainssh"
	"github.com/remote-tunnel/remote-tunnel/internal/wsstream"
)

const (
	hostSubprotocol         = "tunnel-relay-host"
	clientStreamChannelType = "client-ssh-session-stream"
	hostIDHeader            = "X-Tunnels-Host-Process-Id"
	ident                   = "vstunnel-agent_0.1"

	handshakeTimeout   = 15 * time.Second
	dialTimeout        = 10 * time.Second
	unregisterTimeout  = 3 * time.Second
	defaultReconnectLo = 500 * time.Millisecond
	defaultReconnectHi = 30 * time.Second
	// A connection that lasted this long counts as healthy and resets the backoff.
	stableConnection = time.Minute
)

var tunnelIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,58}[a-z0-9]$`)

// Config configures a Host.
type Config struct {
	// ServerURL is the http(s) base URL of the tunnel server. Required.
	ServerURL string
	// UserToken is the bearer token of the user the tunnel belongs to. Exactly one of
	// UserToken and TokenFile is required.
	UserToken string
	// TokenFile is read for the bearer token before every management API call, so a
	// rotated token, such as a projected ServiceAccount token, is picked up.
	TokenFile string
	// TunnelID names the tunnel this host serves. Unless Managed is set it is created
	// if it does not exist. Required: 3 to 60 lowercase letters, digits and hyphens.
	TunnelID string
	// Managed means the tunnel is defined elsewhere, for example by a Tunnel resource:
	// the host neither creates nor changes it, takes the ports to expose from it, and
	// waits for it to appear if it does not exist yet. Ports must then be empty.
	Managed bool
	// Name is an optional display name for the tunnel.
	Name string
	// Ports are the local TCP ports, on 127.0.0.1, exposed to clients.
	Ports []int
	// Servers, if set, enables the VS Code CLI control protocol on the tunnel's control
	// port, through which clients have VS Code Servers started on this host.
	Servers ServerLauncher
	// PingInterval is the WebSocket keepalive interval. Zero selects the default; a
	// negative value disables keepalive.
	PingInterval time.Duration
	// ReconnectMin and ReconnectMax bound the delay between connection attempts. Zero
	// selects a default.
	ReconnectMin time.Duration
	ReconnectMax time.Duration
	// HTTPClient is used for management API calls. Nil selects http.DefaultClient.
	HTTPClient *http.Client
	// Logger defaults to slog.Default().
	Logger *slog.Logger
}

// Host is a tunnel host.
type Host struct {
	cfg    Config
	log    *slog.Logger
	client *mgmtclient.Client
	hostID string
	signer ssh.Signer
	// publicKey is the host key in SSH wire format, base64-encoded: the form clients
	// compare against when they verify the host.
	publicKey string

	mu        sync.Mutex
	ports     []int         // sorted; in managed mode refreshed on every connection
	online    chan struct{} // closed while connected to the relay
	hostToken string        // most recent host token, for unregistering on shutdown
}

// New returns a Host. It does not connect; call Run.
func New(cfg Config) (*Host, error) {
	if !tunnelIDPattern.MatchString(cfg.TunnelID) {
		return nil, fmt.Errorf("agent: invalid tunnel id %q: use 3 to 60 lowercase letters, digits and hyphens", cfg.TunnelID)
	}
	if cfg.Managed && len(cfg.Ports) > 0 {
		return nil, errors.New("agent: a managed tunnel takes its ports from the tunnel; do not configure ports")
	}
	ports, err := exposedPorts(cfg.Ports, cfg.Servers != nil)
	if err != nil {
		return nil, err
	}
	var tokens mgmtclient.TokenSource
	switch {
	case cfg.UserToken != "" && cfg.TokenFile != "":
		return nil, errors.New("agent: set either a user token or a token file, not both")
	case cfg.TokenFile != "":
		tokens = mgmtclient.FileToken(cfg.TokenFile)
	case cfg.UserToken != "":
		tokens = mgmtclient.StaticToken(cfg.UserToken)
	default:
		return nil, errors.New("agent: a user token or a token file is required")
	}
	client, err := mgmtclient.NewWithTokenSource(cfg.ServerURL, tokens, cfg.HTTPClient)
	if err != nil {
		return nil, err
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.PingInterval == 0 {
		cfg.PingInterval = wsstream.DefaultPingInterval
	}
	if cfg.ReconnectMin <= 0 {
		cfg.ReconnectMin = defaultReconnectLo
	}
	if cfg.ReconnectMax < cfg.ReconnectMin {
		cfg.ReconnectMax = max(defaultReconnectHi, cfg.ReconnectMin)
	}

	// Same key type the Dev Tunnels SDK hosts use, so every SDK client accepts it. The
	// key lives only as long as the process: clients fetch the current public key from
	// the tunnel endpoint each time they connect.
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, err
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		return nil, err
	}
	hostID, err := newUUID()
	if err != nil {
		return nil, err
	}
	return &Host{
		cfg:       cfg,
		log:       cfg.Logger.With("tunnel", cfg.TunnelID),
		client:    client,
		hostID:    hostID,
		signer:    signer,
		publicKey: base64.StdEncoding.EncodeToString(signer.PublicKey().Marshal()),
		ports:     ports,
		online:    make(chan struct{}),
	}, nil
}

func newUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = b[6]&0x0f | 0x40 // version 4
	b[8] = b[8]&0x3f | 0x80 // RFC 4122 variant
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// Run keeps the host connected until ctx is cancelled, reconnecting with backoff. It
// returns ctx's error on cancellation, or earlier if the server rejects the user's
// credentials, which retrying cannot fix.
func (h *Host) Run(ctx context.Context) error {
	defer h.unregister()
	delay := h.cfg.ReconnectMin
	for {
		started := time.Now()
		err := h.serve(ctx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// A managed tunnel may simply not have been created yet.
		waitingForTunnel := h.cfg.Managed && mgmtclient.IsStatus(err, http.StatusNotFound)
		if permanent(err) && !waitingForTunnel {
			return fmt.Errorf("agent: the tunnel server refused the request: %w", err)
		}
		if time.Since(started) >= stableConnection {
			delay = h.cfg.ReconnectMin
		}
		// Spread reconnects out so many agents do not hit a restarted server at once.
		wait := delay/2 + time.Duration(mathrand.Int64N(int64(delay/2)+1))
		if waitingForTunnel {
			h.log.Warn("waiting for the tunnel: it does not exist, or does not name this agent's identity as its host",
				"retry-in", wait)
		} else {
			h.log.Warn("disconnected from the tunnel server", "err", err, "retry-in", wait)
		}
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			return ctx.Err()
		}
		delay = min(delay*2, h.cfg.ReconnectMax)
	}
}

// permanent reports whether a management API error cannot go away by retrying:
// rejected credentials, a tunnel id owned by another user, an invalid request.
func permanent(err error) bool {
	var apiErr *mgmtclient.Error
	if !errors.As(err, &apiErr) {
		return false
	}
	status := apiErr.StatusCode
	return status >= 400 && status < 500 && status != http.StatusRequestTimeout && status != http.StatusTooManyRequests
}

// exposedPorts validates the configured ports and adds the control port when this host
// starts VS Code Servers. The control port is served by the agent itself, not forwarded
// to a local port.
func exposedPorts(configured []int, control bool) ([]int, error) {
	ports := slices.Clone(configured)
	if control {
		ports = append(ports, controlproto.Port)
	}
	slices.Sort(ports)
	ports = slices.Compact(ports)
	for _, port := range ports {
		if port < 1 || port > 65535 {
			return nil, fmt.Errorf("agent: invalid port %d", port)
		}
	}
	return ports, nil
}

// register obtains the tunnel and a host token for it. An unmanaged tunnel is created
// or updated with the configured ports; a managed one is only read, and its ports
// become the ones this host exposes.
func (h *Host) register(ctx context.Context) (*mgmtclient.Tunnel, error) {
	if h.cfg.Managed {
		tunnel, err := h.client.GetTunnel(ctx, h.cfg.TunnelID, mgmtclient.ScopeHost)
		if err != nil {
			return nil, err
		}
		configured := make([]int, 0, len(tunnel.Ports))
		for _, port := range tunnel.Ports {
			configured = append(configured, port.PortNumber)
		}
		ports, err := exposedPorts(configured, h.cfg.Servers != nil)
		if err != nil {
			return nil, err
		}
		h.mu.Lock()
		h.ports = ports
		h.mu.Unlock()
		return tunnel, nil
	}
	ports := h.exposed()
	portList := make([]mgmtclient.Port, len(ports))
	for i, port := range ports {
		portList[i] = mgmtclient.Port{PortNumber: port}
	}
	return h.client.PutTunnel(ctx, mgmtclient.Tunnel{
		TunnelID: h.cfg.TunnelID,
		Name:     h.cfg.Name,
		Ports:    portList,
	}, mgmtclient.ScopeHost)
}

// exposed returns the ports clients may reach through this host.
func (h *Host) exposed() []int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.ports
}

// WaitOnline blocks until the host is connected to the relay or ctx is done.
func (h *Host) WaitOnline(ctx context.Context) error {
	h.mu.Lock()
	online := h.online
	h.mu.Unlock()
	select {
	case <-online:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (h *Host) setOnline(online bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if online {
		close(h.online)
	} else {
		h.online = make(chan struct{})
	}
}

func (h *Host) endpointID() string {
	return h.hostID + "-relay"
}

// unregister removes the endpoint so clients stop being pointed at a host that is gone.
func (h *Host) unregister() {
	h.mu.Lock()
	hostToken := h.hostToken
	h.mu.Unlock()
	if hostToken == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), unregisterTimeout)
	defer cancel()
	if err := h.client.DeleteEndpoint(ctx, h.cfg.TunnelID, hostToken, h.endpointID()); err != nil {
		h.log.Debug("removing the endpoint failed", "err", err)
	}
}

// serve performs one connection cycle: register, connect to the relay and serve clients
// until the connection ends. It always returns a non-nil error.
func (h *Host) serve(ctx context.Context) error {
	tunnel, err := h.register(ctx)
	if err != nil {
		return err
	}
	hostToken := tunnel.AccessTokens[mgmtclient.ScopeHost]
	if hostToken == "" {
		return errors.New("the tunnel server returned no host token")
	}
	h.mu.Lock()
	h.hostToken = hostToken
	h.mu.Unlock()

	endpoint, err := h.client.PutEndpoint(ctx, h.cfg.TunnelID, hostToken, mgmtclient.Endpoint{
		ID:             h.endpointID(),
		ConnectionMode: mgmtclient.ConnectionModeTunnelRelay,
		HostID:         h.hostID,
		HostPublicKeys: []string{h.publicKey},
	})
	if err != nil {
		return err
	}

	session, err := h.connectRelay(ctx, endpoint.HostRelayURI, hostToken)
	if err != nil {
		return err
	}
	defer session.Close()
	stop := context.AfterFunc(ctx, func() { session.Close() })
	defer stop()

	h.setOnline(true)
	defer h.setOnline(false)
	h.log.Info("connected to the tunnel server", "relay", endpoint.HostRelayURI, "ports", h.exposed())

	for {
		incoming, err := session.Accept(ctx)
		if err != nil {
			return err
		}
		if incoming.Type() != clientStreamChannelType {
			_ = incoming.Reject(plainssh.UnknownChannelType, "unknown channel type: "+incoming.Type())
			continue
		}
		channel, err := incoming.Accept()
		if err != nil {
			return err
		}
		go h.serveClient(channel)
	}
}

func (h *Host) connectRelay(ctx context.Context, relayURI, hostToken string) (*plainssh.Session, error) {
	if !strings.HasPrefix(relayURI, "ws://") && !strings.HasPrefix(relayURI, "wss://") {
		return nil, fmt.Errorf("the tunnel server returned an unusable relay URI %q", relayURI)
	}
	dialer := websocket.Dialer{
		Subprotocols:     []string{hostSubprotocol},
		HandshakeTimeout: handshakeTimeout,
		Proxy:            http.ProxyFromEnvironment,
	}
	header := http.Header{}
	header.Set("Authorization", "tunnel "+hostToken)
	header.Set(hostIDHeader, h.hostID)
	header.Set("User-Agent", ident)
	conn, resp, err := dialer.DialContext(ctx, relayURI, header)
	if err != nil {
		if resp != nil {
			return nil, fmt.Errorf("the relay refused the connection with status %d", resp.StatusCode)
		}
		return nil, fmt.Errorf("connecting to the relay: %w", err)
	}
	if conn.Subprotocol() != hostSubprotocol {
		conn.Close()
		return nil, fmt.Errorf("the relay selected subprotocol %q, want %q", conn.Subprotocol(), hostSubprotocol)
	}
	handshakeCtx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()
	return plainssh.Handshake(handshakeCtx, wsstream.New(conn, h.cfg.PingInterval), plainssh.Config{
		Role:  plainssh.RoleClient,
		Ident: ident,
	})
}

// serveClient runs the end-to-end encrypted SSH server session for one client.
func (h *Host) serveClient(channel *plainssh.Channel) {
	defer channel.Close()

	// The relay has already checked the client's connect token, so the session itself
	// asks for no further authentication, as SDK hosts do.
	config := &ssh.ServerConfig{NoClientAuth: true, ServerVersion: "SSH-2.0-" + ident}
	config.AddHostKey(h.signer)

	// The channel has no deadlines, so bound the handshake by closing it on a timer.
	timer := time.AfterFunc(handshakeTimeout, func() { channel.Close() })
	conn, channels, requests, err := ssh.NewServerConn(channelConn{channel}, config)
	timer.Stop()
	if err != nil {
		h.log.Debug("client handshake failed", "err", err)
		return
	}
	defer conn.Close()
	h.log.Debug("client connected", "client", string(conn.ClientVersion()))

	go h.answerRequests(requests)
	go h.announcePorts(conn)
	for incoming := range channels {
		go h.handleChannel(incoming)
	}
	h.log.Debug("client disconnected")
}

// answerRequests replies to the client's session requests. Ports are fixed for the
// lifetime of the host, so a refresh request has nothing to do.
func (h *Host) answerRequests(requests <-chan *ssh.Request) {
	for request := range requests {
		if request.WantReply {
			_ = request.Reply(request.Type == "RefreshPorts", nil)
		}
	}
}

// forwardRequest is the payload of a "tcpip-forward" request (RFC 4254 section 7.1).
type forwardRequest struct {
	Address string
	Port    uint32
}

// announcePorts tells the client which ports it can reach through this host.
func (h *Host) announcePorts(conn *ssh.ServerConn) {
	for _, port := range h.exposed() {
		payload := ssh.Marshal(forwardRequest{Address: "127.0.0.1", Port: uint32(port)})
		accepted, _, err := conn.SendRequest("tcpip-forward", true, payload)
		if err != nil {
			return
		}
		if !accepted {
			h.log.Debug("client declined a forwarded port", "port", port)
		}
	}
}

// channelOpen is the type-specific data of "forwarded-tcpip" and "direct-tcpip"
// channels (RFC 4254 sections 7.1 and 7.2). Both start with the target address and
// port. SDK clients append fields of their own, which Rest absorbs.
type channelOpen struct {
	Address       string
	Port          uint32
	OriginAddress string
	OriginPort    uint32
	Rest          []byte `ssh:"rest"`
}

// handleChannel connects one client channel to a local port.
func (h *Host) handleChannel(incoming ssh.NewChannel) {
	if kind := incoming.ChannelType(); kind != "forwarded-tcpip" && kind != "direct-tcpip" {
		_ = incoming.Reject(ssh.UnknownChannelType, "unknown channel type: "+kind)
		return
	}
	var open channelOpen
	if err := ssh.Unmarshal(incoming.ExtraData(), &open); err != nil {
		_ = incoming.Reject(ssh.ConnectionFailed, "malformed channel open request")
		return
	}
	port := int(open.Port)
	// Whatever address the client names, only the configured ports on the loopback
	// interface are reachable.
	if _, exposed := slices.BinarySearch(h.exposed(), port); !exposed {
		_ = incoming.Reject(ssh.Prohibited, fmt.Sprintf("port %d is not forwarded by this host", port))
		return
	}
	if h.cfg.Servers != nil && port == controlproto.Port {
		channel, requests, err := incoming.Accept()
		if err != nil {
			return
		}
		go ssh.DiscardRequests(requests)
		serveControl(h.log, h.cfg.Servers, h.cfg.TunnelID, channel)
		return
	}
	target, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), dialTimeout)
	if err != nil {
		_ = incoming.Reject(ssh.ConnectionFailed, fmt.Sprintf("connecting to local port %d failed", port))
		return
	}
	defer target.Close()
	channel, requests, err := incoming.Accept()
	if err != nil {
		return
	}
	defer channel.Close()
	go ssh.DiscardRequests(requests)

	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(target, channel)
		if tcp, ok := target.(*net.TCPConn); ok {
			_ = tcp.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(channel, target)
		_ = channel.CloseWrite()
		done <- struct{}{}
	}()
	<-done
	<-done
}

// channelConn presents a relay channel as the net.Conn the SSH library asks for.
// Addresses are placeholders and deadlines are not supported.
type channelConn struct {
	*plainssh.Channel
}

type channelAddr struct{}

func (channelAddr) Network() string { return "tunnel" }
func (channelAddr) String() string  { return "tunnel-relay" }

func (channelConn) LocalAddr() net.Addr              { return channelAddr{} }
func (channelConn) RemoteAddr() net.Addr             { return channelAddr{} }
func (channelConn) SetDeadline(time.Time) error      { return nil }
func (channelConn) SetReadDeadline(time.Time) error  { return nil }
func (channelConn) SetWriteDeadline(time.Time) error { return nil }
