package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/crypto/ssh"

	"github.com/remote-tunnel/remote-tunnel/internal/management"
	"github.com/remote-tunnel/remote-tunnel/internal/mgmtclient"
	"github.com/remote-tunnel/remote-tunnel/internal/server"
	"github.com/remote-tunnel/remote-tunnel/internal/token"
	"github.com/remote-tunnel/remote-tunnel/internal/wsstream"
)

const (
	testTimeout   = 15 * time.Second
	testUserToken = "agent-test-user-token"
	// relayRetryWindow is how long a test client retries a relay that does not have
	// the host registered yet.
	relayRetryWindow = 5 * time.Second
	otherToken       = "agent-test-other-token"
	testTunnelID     = "agent-test-tunnel"
)

func testContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), testTimeout)
	t.Cleanup(cancel)
	return ctx
}

func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// startServer runs the real tunnel server on a loopback port and returns its base URL.
func startServer(t *testing.T) string {
	t.Helper()
	return startServerWith(t, nil, management.StaticTokens{testUserToken: {Name: "tester"}, otherToken: {Name: "other"}})
}

// startServerWith runs the real tunnel server with the given store (nil for a fresh
// one) and authenticator.
func startServerWith(t *testing.T, store management.Store, authenticator management.Authenticator) string {
	t.Helper()
	httpServer := httptest.NewUnstartedServer(nil)
	baseURL := "http://localhost:" + strconv.Itoa(httpServer.Listener.Addr().(*net.TCPAddr).Port)
	tunnelServer, err := server.New(server.Config{
		PublicURL:     baseURL,
		Authenticator: authenticator,
		Store:         store,
		SigningKey:    bytes.Repeat([]byte{9}, token.MinKeySize),
		PingInterval:  -1,
		Logger:        quietLogger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	httpServer.Config.Handler = tunnelServer.Handler()
	httpServer.Start()
	t.Cleanup(func() {
		tunnelServer.Close()
		httpServer.Close()
	})
	return baseURL
}

// startEcho runs a TCP echo server on a loopback port and returns the port.
func startEcho(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	return listener.Addr().(*net.TCPAddr).Port
}

// closedPort returns a loopback port with nothing listening on it.
func closedPort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	listener.Close()
	return port
}

// startHost runs a Host until the test ends and waits for it to come online. The
// returned function stops it and reports what Run returned.
func startHost(t *testing.T, baseURL string, ports ...int) (*Host, func() error) {
	t.Helper()
	host, err := New(Config{
		ServerURL:    baseURL,
		UserToken:    testUserToken,
		TunnelID:     testTunnelID,
		Name:         "agent test",
		Ports:        ports,
		PingInterval: -1,
		ReconnectMin: 10 * time.Millisecond,
		ReconnectMax: 50 * time.Millisecond,
		Logger:       quietLogger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() { result <- host.Run(ctx) }()
	stop := func() error {
		cancel()
		select {
		case err := <-result:
			result <- err
			return err
		case <-time.After(5 * time.Second):
			return errors.New("Run did not return after cancellation")
		}
	}
	t.Cleanup(func() { _ = stop() })
	if err := host.WaitOnline(testContext(t)); err != nil {
		t.Fatalf("the host did not come online: %v", err)
	}
	return host, stop
}

// testClient is a minimal tunnel client: what an SDK client does, written against the
// SSH library directly.
type testClient struct {
	conn      ssh.Conn
	announced chan int
}

// connectClient looks the tunnel up, connects to its client relay endpoint and runs the
// SSH client handshake with the host, verifying the host key published in the endpoint.
func connectClient(t *testing.T, baseURL string) (*testClient, error) {
	t.Helper()
	ctx := testContext(t)
	api, err := mgmtclient.New(baseURL, testUserToken, nil)
	if err != nil {
		t.Fatal(err)
	}
	tunnel, err := api.GetTunnel(ctx, testTunnelID, mgmtclient.ScopeConnect)
	if err != nil {
		return nil, err
	}
	if len(tunnel.Endpoints) == 0 {
		return nil, errors.New("the tunnel has no endpoint")
	}
	endpoint := tunnel.Endpoints[0]

	header := http.Header{}
	header.Set("Authorization", "tunnel "+tunnel.AccessTokens[mgmtclient.ScopeConnect])
	dialer := websocket.Dialer{Subprotocols: []string{"tunnel-relay-client"}, HandshakeTimeout: testTimeout}
	// The host considers itself online once its side of the SSH handshake with the
	// relay is done, a moment before the relay has registered it; meanwhile the relay
	// answers 502. Retry that, as the Dev Tunnels clients do.
	var ws *websocket.Conn
	for retryUntil := time.Now().Add(relayRetryWindow); ; {
		var resp *http.Response
		ws, resp, err = dialer.DialContext(ctx, endpoint.ClientRelayURI, header)
		if err == nil {
			break
		}
		if resp == nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusBadGateway || time.Now().After(retryUntil) {
			return nil, fmt.Errorf("relay status %d", resp.StatusCode)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
	t.Cleanup(func() { ws.Close() })

	config := &ssh.ClientConfig{
		User: "tunnel",
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			presented := base64.StdEncoding.EncodeToString(key.Marshal())
			if !slices.Contains(endpoint.HostPublicKeys, presented) {
				return errors.New("the host key is not among the published keys")
			}
			return nil
		},
	}
	conn, channels, requests, err := ssh.NewClientConn(streamConn{wsstream.New(ws, 0)}, "tunnel", config)
	if err != nil {
		return nil, fmt.Errorf("ssh handshake: %w", err)
	}
	t.Cleanup(func() { conn.Close() })

	client := &testClient{conn: conn, announced: make(chan int, 16)}
	go func() {
		for request := range requests {
			if request.Type != "tcpip-forward" {
				if request.WantReply {
					_ = request.Reply(false, nil)
				}
				continue
			}
			var forward forwardRequest
			if err := ssh.Unmarshal(request.Payload, &forward); err != nil {
				_ = request.Reply(false, nil)
				continue
			}
			client.announced <- int(forward.Port)
			_ = request.Reply(true, ssh.Marshal(struct{ Port uint32 }{forward.Port}))
		}
	}()
	go func() {
		for incoming := range channels {
			_ = incoming.Reject(ssh.Prohibited, "the test client accepts no channels")
		}
	}()
	return client, nil
}

func (c *testClient) open(kind string, port int) (ssh.Channel, error) {
	channel, requests, err := c.conn.OpenChannel(kind, ssh.Marshal(channelOpen{
		Address:       "127.0.0.1",
		Port:          uint32(port),
		OriginAddress: "127.0.0.1",
		OriginPort:    1,
	}))
	if err != nil {
		return nil, err
	}
	go ssh.DiscardRequests(requests)
	return channel, nil
}

// streamConn presents a WebSocket stream as the net.Conn the SSH library asks for.
type streamConn struct {
	*wsstream.Stream
}

func (streamConn) LocalAddr() net.Addr              { return channelAddr{} }
func (streamConn) RemoteAddr() net.Addr             { return channelAddr{} }
func (streamConn) SetDeadline(time.Time) error      { return nil }
func (streamConn) SetReadDeadline(time.Time) error  { return nil }
func (streamConn) SetWriteDeadline(time.Time) error { return nil }

// echoRoundTrip writes payload to an echoing channel, half-closes it and checks that
// exactly the same bytes come back followed by EOF.
func echoRoundTrip(channel ssh.Channel, payload []byte) error {
	writeErr := make(chan error, 1)
	go func() {
		_, err := channel.Write(payload)
		if err == nil {
			err = channel.CloseWrite()
		}
		writeErr <- err
	}()
	got, err := io.ReadAll(channel)
	if err != nil {
		return fmt.Errorf("reading the echo: %w", err)
	}
	if err := <-writeErr; err != nil {
		return fmt.Errorf("writing: %w", err)
	}
	if !bytes.Equal(got, payload) {
		return fmt.Errorf("echo mismatch: got %d bytes, want %d", len(got), len(payload))
	}
	return nil
}

func randomPayload(t *testing.T, size int) []byte {
	t.Helper()
	payload := make([]byte, size)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	return payload
}

func rejection(err error) ssh.RejectionReason {
	var openErr *ssh.OpenChannelError
	if errors.As(err, &openErr) {
		return openErr.Reason
	}
	return 0
}

func TestClientReachesForwardedPort(t *testing.T) {
	baseURL := startServer(t)
	echoPort, otherPort := startEcho(t), startEcho(t)
	startHost(t, baseURL, otherPort, echoPort, echoPort)

	client, err := connectClient(t, baseURL)
	if err != nil {
		t.Fatal(err)
	}

	// The host announces each of its ports once, in order.
	want := []int{echoPort, otherPort}
	slices.Sort(want)
	for _, port := range want {
		select {
		case got := <-client.announced:
			if got != port {
				t.Errorf("announced port %d, want %d", got, port)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("port %d was not announced", port)
		}
	}

	for _, kind := range []string{"forwarded-tcpip", "direct-tcpip"} {
		channel, err := client.open(kind, echoPort)
		if err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		if err := echoRoundTrip(channel, randomPayload(t, 3<<20+7)); err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		channel.Close()
	}
}

func TestOnlyConfiguredPortsAreReachable(t *testing.T) {
	baseURL := startServer(t)
	echoPort, deadPort, hiddenPort := startEcho(t), closedPort(t), startEcho(t)
	startHost(t, baseURL, echoPort, deadPort)

	client, err := connectClient(t, baseURL)
	if err != nil {
		t.Fatal(err)
	}

	// A port that is listening on the host but was not configured stays out of reach.
	if _, err := client.open("forwarded-tcpip", hiddenPort); rejection(err) != ssh.Prohibited {
		t.Errorf("opening an unexposed port: %v, want a prohibited rejection", err)
	}
	if _, err := client.open("direct-tcpip", 22); rejection(err) != ssh.Prohibited {
		t.Errorf("opening port 22: %v, want a prohibited rejection", err)
	}
	if _, err := client.open("forwarded-tcpip", deadPort); rejection(err) != ssh.ConnectionFailed {
		t.Errorf("opening an exposed port with no listener: %v, want a connection failure", err)
	}
	if _, _, err := client.conn.OpenChannel("session", nil); rejection(err) != ssh.UnknownChannelType {
		t.Errorf("opening a session channel: %v, want an unknown channel type rejection", err)
	}
	if _, _, err := client.conn.OpenChannel("forwarded-tcpip", []byte{1, 2}); rejection(err) != ssh.ConnectionFailed {
		t.Errorf("a malformed open request: %v, want a connection failure", err)
	}

	// The refusals leave the session usable.
	channel, err := client.open("forwarded-tcpip", echoPort)
	if err != nil {
		t.Fatal(err)
	}
	if err := echoRoundTrip(channel, []byte("still works")); err != nil {
		t.Fatal(err)
	}
}

func TestConcurrentClients(t *testing.T) {
	baseURL := startServer(t)
	echoPort := startEcho(t)
	startHost(t, baseURL, echoPort)

	errs := make(chan error, 4)
	for i := range 4 {
		client, err := connectClient(t, baseURL)
		if err != nil {
			t.Fatal(err)
		}
		payload := randomPayload(t, 600*1024+i)
		go func() {
			channel, err := client.open("forwarded-tcpip", echoPort)
			if err != nil {
				errs <- err
				return
			}
			errs <- echoRoundTrip(channel, payload)
		}()
	}
	for range 4 {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
}

func TestReconnectsAfterLosingTheRelay(t *testing.T) {
	baseURL := startServer(t)
	echoPort := startEcho(t)
	startHost(t, baseURL, echoPort)

	first, err := connectClient(t, baseURL)
	if err != nil {
		t.Fatal(err)
	}

	// Deleting the tunnel makes the server drop the host. The host must notice, create
	// the tunnel again and come back without any help.
	api, _ := mgmtclient.New(baseURL, testUserToken, nil)
	if err := api.DeleteTunnel(testContext(t), testTunnelID); err != nil {
		t.Fatal(err)
	}
	closed := make(chan error, 1)
	go func() { closed <- first.conn.Wait() }()
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("the client of the dropped host was not disconnected")
	}

	var client *testClient
	deadline := time.Now().Add(5 * time.Second)
	for {
		if client, err = connectClient(t, baseURL); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the host did not come back: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	channel, err := client.open("forwarded-tcpip", echoPort)
	if err != nil {
		t.Fatal(err)
	}
	if err := echoRoundTrip(channel, []byte("back again")); err != nil {
		t.Fatal(err)
	}
}

func TestStopUnregistersTheEndpoint(t *testing.T) {
	baseURL := startServer(t)
	_, stop := startHost(t, baseURL, startEcho(t))

	api, _ := mgmtclient.New(baseURL, testUserToken, nil)
	tunnel, err := api.GetTunnel(testContext(t), testTunnelID)
	if err != nil || len(tunnel.Endpoints) != 1 || len(tunnel.Ports) != 1 || tunnel.Name != "agent test" {
		t.Fatalf("tunnel while the host is online: %+v, %v", tunnel, err)
	}

	if err := stop(); !errors.Is(err, context.Canceled) {
		t.Fatalf("Run returned %v, want context.Canceled", err)
	}
	tunnel, err = api.GetTunnel(testContext(t), testTunnelID)
	if err != nil || len(tunnel.Endpoints) != 0 {
		t.Fatalf("tunnel after the host stopped: %+v, %v", tunnel, err)
	}
	if _, err := connectClient(t, baseURL); err == nil {
		t.Error("a client must not be able to connect after the host stopped")
	}
}

func TestRunFailsOnRejectedCredentials(t *testing.T) {
	baseURL := startServer(t)
	host, err := New(Config{
		ServerURL:    baseURL,
		UserToken:    "not-the-right-token",
		TunnelID:     testTunnelID,
		ReconnectMin: 10 * time.Millisecond,
		Logger:       quietLogger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	// Retrying cannot fix bad credentials, so Run gives up instead of looping forever.
	err = host.Run(testContext(t))
	if !mgmtclient.IsStatus(err, http.StatusUnauthorized) {
		t.Fatalf("Run returned %v, want an unauthorized error", err)
	}
}

func TestRunFailsWhenTheTunnelBelongsToAnotherUser(t *testing.T) {
	baseURL := startServer(t)
	other, _ := mgmtclient.New(baseURL, otherToken, nil)
	if _, err := other.PutTunnel(testContext(t), mgmtclient.Tunnel{TunnelID: testTunnelID}); err != nil {
		t.Fatal(err)
	}
	host, err := New(Config{
		ServerURL:    baseURL,
		UserToken:    testUserToken,
		TunnelID:     testTunnelID,
		ReconnectMin: 10 * time.Millisecond,
		Logger:       quietLogger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	// The id is taken; retrying cannot change that, so Run gives up.
	if err := host.Run(testContext(t)); !mgmtclient.IsStatus(err, http.StatusNotFound) {
		t.Fatalf("Run returned %v, want a not found error", err)
	}
}

func TestPermanentErrors(t *testing.T) {
	for status, want := range map[int]bool{
		http.StatusBadRequest: true, http.StatusUnauthorized: true, http.StatusForbidden: true, http.StatusNotFound: true,
		http.StatusRequestTimeout: false, http.StatusTooManyRequests: false, http.StatusInternalServerError: false, http.StatusBadGateway: false,
	} {
		if got := permanent(&mgmtclient.Error{StatusCode: status}); got != want {
			t.Errorf("permanent(%d) = %v, want %v", status, got, want)
		}
	}
	if permanent(errors.New("connection refused")) {
		t.Error("a network error must not be permanent")
	}
}

func TestRunRetriesWhileTheServerIsDown(t *testing.T) {
	// Reserve an address, start the host against it, and only then bring the server up.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	baseURL := "http://localhost:" + strconv.Itoa(listener.Addr().(*net.TCPAddr).Port)
	listener.Close()

	host, err := New(Config{
		ServerURL:    baseURL,
		UserToken:    testUserToken,
		TunnelID:     testTunnelID,
		PingInterval: -1,
		ReconnectMin: 10 * time.Millisecond,
		ReconnectMax: 40 * time.Millisecond,
		Logger:       quietLogger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = host.Run(ctx) }()
	time.Sleep(100 * time.Millisecond)

	tunnelServer, err := server.New(server.Config{
		PublicURL:     baseURL,
		Authenticator: management.StaticTokens{testUserToken: {Name: "tester"}},
		SigningKey:    bytes.Repeat([]byte{9}, token.MinKeySize),
		PingInterval:  -1,
		Logger:        quietLogger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	listener, err = net.Listen("tcp", listener.Addr().String())
	if err != nil {
		t.Skipf("the reserved port was taken by another process: %v", err)
	}
	httpServer := &http.Server{Handler: tunnelServer.Handler()}
	go func() { _ = httpServer.Serve(listener) }()
	defer func() {
		tunnelServer.Close()
		httpServer.Close()
	}()

	if err := host.WaitOnline(testContext(t)); err != nil {
		t.Fatalf("the host did not come online once the server was up: %v", err)
	}
}

// A managed tunnel is defined elsewhere, here directly in the store as a Tunnel
// resource would define it, and served by an agent that authenticates as the tunnel's
// host identity, the way an agent in a pod uses its ServiceAccount token.
func TestManagedTunnel(t *testing.T) {
	const agentIdentity = "system:serviceaccount:dev:agent"
	store := management.NewMemoryStore()
	baseURL := startServerWith(t, store, management.StaticTokens{
		testUserToken:          {Name: "tester"},
		"agent-sa-token-12345": {Name: agentIdentity},
	})
	echoPort, hiddenPort := startEcho(t), startEcho(t)
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("agent-sa-token-12345\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	host, err := New(Config{
		ServerURL:    baseURL,
		TokenFile:    tokenFile,
		TunnelID:     testTunnelID,
		Managed:      true,
		PingInterval: -1,
		ReconnectMin: 10 * time.Millisecond,
		ReconnectMax: 40 * time.Millisecond,
		Logger:       quietLogger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	result := make(chan error, 1)
	go func() { result <- host.Run(ctx) }()

	// The tunnel does not exist yet. The agent waits for it instead of giving up.
	time.Sleep(150 * time.Millisecond)
	select {
	case err := <-result:
		t.Fatalf("Run returned before the tunnel existed: %v", err)
	default:
	}

	if _, err := store.Create(context.Background(), management.Tunnel{
		ID:           testTunnelID,
		Instance:     "instance-1",
		Owner:        "tester",
		HostIdentity: agentIdentity,
		Ports:        map[int]management.Port{echoPort: {Number: echoPort}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := host.WaitOnline(testContext(t)); err != nil {
		t.Fatalf("the host did not come online once the tunnel existed: %v", err)
	}
	// The agent did not change the tunnel it serves.
	stored, _ := store.Get(context.Background(), testTunnelID)
	if stored.Owner != "tester" || len(stored.Ports) != 1 || len(stored.Endpoints) != 1 {
		t.Errorf("tunnel after the agent connected: %+v", stored)
	}

	client, err := connectClient(t, baseURL)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case port := <-client.announced:
		if port != echoPort {
			t.Errorf("announced port %d, want the tunnel's port %d", port, echoPort)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the tunnel's port was not announced")
	}
	channel, err := client.open("forwarded-tcpip", echoPort)
	if err != nil {
		t.Fatal(err)
	}
	if err := echoRoundTrip(channel, []byte("managed")); err != nil {
		t.Fatal(err)
	}
	if _, err := client.open("forwarded-tcpip", hiddenPort); rejection(err) != ssh.Prohibited {
		t.Errorf("a port not listed in the tunnel: %v, want a prohibited rejection", err)
	}
}

func TestNewValidatesConfig(t *testing.T) {
	valid := Config{ServerURL: "https://tunnel.example.com", UserToken: "token", TunnelID: "my-tunnel", Ports: []int{8080}}
	if _, err := New(valid); err != nil {
		t.Fatalf("a valid config was refused: %v", err)
	}
	for name, change := range map[string]func(*Config){
		"no server url":      func(c *Config) { c.ServerURL = "" },
		"websocket url":      func(c *Config) { c.ServerURL = "wss://tunnel.example.com" },
		"no token":           func(c *Config) { c.UserToken = "" },
		"no tunnel id":       func(c *Config) { c.TunnelID = "" },
		"uppercase id":       func(c *Config) { c.TunnelID = "My-Tunnel" },
		"port zero":          func(c *Config) { c.Ports = []int{0} },
		"port out of range":  func(c *Config) { c.Ports = []int{70000} },
		"token and file":     func(c *Config) { c.TokenFile = "/run/token" },
		"managed with ports": func(c *Config) { c.Managed = true },
	} {
		cfg := valid
		change(&cfg)
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: New must fail", name)
		}
	}
}
