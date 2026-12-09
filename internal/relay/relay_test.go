package relay

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/remote-tunnel/remote-tunnel/internal/plainssh"
	"github.com/remote-tunnel/remote-tunnel/internal/wsstream"
)

const (
	testTimeout = 10 * time.Second
	hostToken   = "host-token"
	clientToken = "client-token"
)

// staticAuth grants the host scope to hostToken and the connect scope to clientToken,
// for instance testInstance of every tunnel. The tunnel id "missing" does not exist.
type staticAuth struct{}

const testInstance = "instance-1"

func (staticAuth) Authorize(r *http.Request, tunnelID string, scope Scope) (string, error) {
	token, ok := AccessToken(r)
	if !ok || (token != hostToken && token != clientToken) {
		return "", ErrUnauthorized
	}
	if tunnelID == "missing" {
		return "", ErrNotFound
	}
	if (scope == ScopeHost) != (token == hostToken) {
		return "", ErrForbidden
	}
	return testInstance, nil
}

func testContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), testTimeout)
	t.Cleanup(cancel)
	return ctx
}

// newTestRelay starts a relay behind an httptest server and returns it with the ws://
// base URL.
func newTestRelay(t *testing.T, cfg Config) (*Relay, string) {
	t.Helper()
	cfg.Authorizer = staticAuth{}
	cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	if cfg.PingInterval == 0 {
		cfg.PingInterval = -1
	}
	relay, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(relay.Handler())
	t.Cleanup(func() {
		relay.Close()
		server.Close()
	})
	return relay, "ws" + strings.TrimPrefix(server.URL, "http")
}

type dialOptions struct {
	token        string
	subprotocols []string
	hostID       string
}

func dial(t *testing.T, url string, opts dialOptions) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	header := http.Header{}
	if opts.token != "" {
		header.Set("Authorization", "tunnel "+opts.token)
	}
	if opts.hostID != "" {
		header.Set(HostIDHeader, opts.hostID)
	}
	dialer := websocket.Dialer{Subprotocols: opts.subprotocols, HandshakeTimeout: testTimeout}
	conn, resp, err := dialer.DialContext(testContext(t), url, header)
	if conn != nil {
		t.Cleanup(func() { conn.Close() })
	}
	return conn, resp, err
}

// connectHost connects to the host endpoint the way the SDKs do, offering V2 before V1,
// and completes the SSH handshake.
func connectHost(t *testing.T, base, tunnelID, hostID string) *plainssh.Session {
	t.Helper()
	conn, _, err := dial(t, base+HostPathPrefix+tunnelID, dialOptions{
		token:        hostToken,
		subprotocols: []string{"tunnel-relay-host-v2-dev", HostSubprotocol},
		hostID:       hostID,
	})
	if err != nil {
		t.Fatalf("host dial: %v", err)
	}
	if got := conn.Subprotocol(); got != HostSubprotocol {
		t.Fatalf("negotiated host subprotocol = %q", got)
	}
	session, err := plainssh.Handshake(testContext(t), wsstream.New(conn, 0), plainssh.Config{Role: plainssh.RoleClient})
	if err != nil {
		t.Fatalf("host handshake: %v", err)
	}
	t.Cleanup(func() { session.Close() })
	return session
}

// serveEcho accepts client streams on the host session and echoes them. Each stream's
// outcome is sent on the returned channel once the client side has ended.
func serveEcho(t *testing.T, session *plainssh.Session) <-chan error {
	t.Helper()
	ended := make(chan error, 16)
	go func() {
		for {
			nc, err := session.Accept(context.Background())
			if err != nil {
				return
			}
			if nc.Type() != ClientStreamChannelType {
				t.Errorf("channel type = %q", nc.Type())
			}
			channel, err := nc.Accept()
			if err != nil {
				return
			}
			go func() {
				_, err := io.Copy(channel, channel)
				_ = channel.Close()
				ended <- err
			}()
		}
	}()
	return ended
}

// connectFirstHost connects a host to a relay that has none yet and waits until the
// relay has registered it. Registration happens just after the handshake on the server
// side, so a client that connects immediately could otherwise still be told that no host
// is there.
func connectFirstHost(t *testing.T, relay *Relay, base, tunnelID, hostID string) *plainssh.Session {
	t.Helper()
	session := connectHost(t, base, tunnelID, hostID)
	waitFor(t, "host registered", func() bool { return relay.hostCount() == 1 })
	return session
}

func connectClient(t *testing.T, base, tunnelID string) *wsstream.Stream {
	t.Helper()
	conn, _, err := dial(t, base+ClientPathPrefix+tunnelID, dialOptions{
		token:        clientToken,
		subprotocols: []string{"tunnel-relay-client-v2-dev", ClientSubprotocol},
	})
	if err != nil {
		t.Fatalf("client dial: %v", err)
	}
	if got := conn.Subprotocol(); got != ClientSubprotocol {
		t.Fatalf("negotiated client subprotocol = %q", got)
	}
	return wsstream.New(conn, 0)
}

// roundTrip writes payload to an echoing stream and reads the same number of bytes back.
func roundTrip(stream io.ReadWriter, payload []byte) error {
	writeErr := make(chan error, 1)
	go func() {
		_, err := stream.Write(payload)
		writeErr <- err
	}()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(stream, got); err != nil {
		return err
	}
	if err := <-writeErr; err != nil {
		return err
	}
	if !bytes.Equal(got, payload) {
		return errors.New("echo mismatch")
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

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for: %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (r *Relay) hostCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.hosts)
}

func TestClientReachesHost(t *testing.T) {
	relay, base := newTestRelay(t, Config{})
	ended := serveEcho(t, connectFirstHost(t, relay, base, "tunnel1", "host-a"))

	client := connectClient(t, base, "tunnel1")
	// Several SSH windows, so the relay must keep both flow-control loops moving.
	if err := roundTrip(client, randomPayload(t, 3<<20+17)); err != nil {
		t.Fatal(err)
	}

	// When the client leaves, the host sees the end of its stream.
	client.Close()
	select {
	case <-ended:
	case <-time.After(3 * time.Second):
		t.Fatal("the host did not see the client leave")
	}
}

func TestConcurrentClients(t *testing.T) {
	relay, base := newTestRelay(t, Config{})
	serveEcho(t, connectFirstHost(t, relay, base, "tunnel1", ""))

	var wg sync.WaitGroup
	for i := range 8 {
		payload := randomPayload(t, 400*1024+i)
		client := connectClient(t, base, "tunnel1")
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer client.Close()
			if err := roundTrip(client, payload); err != nil {
				t.Errorf("client %d: %v", i, err)
			}
		}()
	}
	wg.Wait()
}

func TestRefusedConnections(t *testing.T) {
	relay, base := newTestRelay(t, Config{})
	connectFirstHost(t, relay, base, "busy", "host-a")

	cases := []struct {
		name string
		path string
		opts dialOptions
		want int
	}{
		{"host without a token", HostPathPrefix + "t", dialOptions{subprotocols: []string{HostSubprotocol}}, http.StatusUnauthorized},
		{"host with an unknown token", HostPathPrefix + "t", dialOptions{token: "nope", subprotocols: []string{HostSubprotocol}}, http.StatusUnauthorized},
		{"host with a connect token", HostPathPrefix + "t", dialOptions{token: clientToken, subprotocols: []string{HostSubprotocol}}, http.StatusForbidden},
		{"client with a host token", ClientPathPrefix + "t", dialOptions{token: hostToken, subprotocols: []string{ClientSubprotocol}}, http.StatusForbidden},
		{"unknown tunnel", ClientPathPrefix + "missing", dialOptions{token: clientToken, subprotocols: []string{ClientSubprotocol}}, http.StatusNotFound},
		{"invalid tunnel id", HostPathPrefix + strings.Repeat("a", 65), dialOptions{token: hostToken, subprotocols: []string{HostSubprotocol}}, http.StatusBadRequest},
		{"host without the subprotocol", HostPathPrefix + "t", dialOptions{token: hostToken}, http.StatusBadRequest},
		{"host offering only V2", HostPathPrefix + "t", dialOptions{token: hostToken, subprotocols: []string{"tunnel-relay-host-v2-dev"}}, http.StatusBadRequest},
		{"client with the host subprotocol", ClientPathPrefix + "busy", dialOptions{token: clientToken, subprotocols: []string{HostSubprotocol}}, http.StatusBadRequest},
		{"client without a connected host", ClientPathPrefix + "idle", dialOptions{token: clientToken, subprotocols: []string{ClientSubprotocol}}, http.StatusBadGateway},
		{"second host process", HostPathPrefix + "busy", dialOptions{token: hostToken, subprotocols: []string{HostSubprotocol}, hostID: "host-b"}, http.StatusConflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, resp, err := dial(t, base+tc.path, tc.opts)
			if !errors.Is(err, websocket.ErrBadHandshake) {
				t.Fatalf("dial error = %v, want a refused handshake", err)
			}
			if resp.StatusCode != tc.want {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tc.want)
			}
		})
	}
}

func TestHostReconnectReplacesSession(t *testing.T) {
	relay, base := newTestRelay(t, Config{})

	first := connectFirstHost(t, relay, base, "tunnel1", "host-a")

	// The same process connecting again takes over, and the stale session is dropped.
	// The relay closes the old session only after registering the new one, so seeing it
	// end also means the new host is in place.
	second := connectHost(t, base, "tunnel1", "host-a")
	select {
	case <-first.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("the replaced session was not closed")
	}
	if second.Err() != nil {
		t.Fatalf("the new session failed: %v", second.Err())
	}

	// A host that sends no id is treated as a reconnect as well.
	third := connectHost(t, base, "tunnel1", "")
	select {
	case <-second.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("the session replaced by an anonymous host was not closed")
	}

	// Clients reach the newest host.
	serveEcho(t, third)
	client := connectClient(t, base, "tunnel1")
	if err := roundTrip(client, []byte("hello")); err != nil {
		t.Fatal(err)
	}
	if relay.hostCount() != 1 {
		t.Fatalf("hosts registered = %d, want 1", relay.hostCount())
	}
}

func TestHostDisconnectEndsClients(t *testing.T) {
	relay, base := newTestRelay(t, Config{})
	host := connectFirstHost(t, relay, base, "tunnel1", "host-a")
	serveEcho(t, host)

	client := connectClient(t, base, "tunnel1")
	if err := roundTrip(client, []byte("hello")); err != nil {
		t.Fatal(err)
	}

	host.Close()
	readErr := make(chan error, 1)
	go func() {
		_, err := client.Read(make([]byte, 1))
		readErr <- err
	}()
	select {
	case err := <-readErr:
		if err == nil {
			t.Fatal("the client read must fail after the host disconnected")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the client was not disconnected")
	}

	waitFor(t, "host unregistered", func() bool { return relay.hostCount() == 0 })
	_, resp, err := dial(t, base+ClientPathPrefix+"tunnel1", dialOptions{token: clientToken, subprotocols: []string{ClientSubprotocol}})
	if !errors.Is(err, websocket.ErrBadHandshake) || resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("dial after the host left: err=%v", err)
	}
}

func TestHostRefusesStream(t *testing.T) {
	relay, base := newTestRelay(t, Config{})
	host := connectFirstHost(t, relay, base, "tunnel1", "host-a")
	go func() {
		nc, err := host.Accept(context.Background())
		if err != nil {
			return
		}
		_ = nc.Reject(plainssh.ConnectionFailed, "host is shutting down")
	}()

	client := connectClient(t, base, "tunnel1")
	_, err := client.Read(make([]byte, 1))
	var closeErr *websocket.CloseError
	if !errors.As(err, &closeErr) || closeErr.Code != websocket.CloseTryAgainLater {
		t.Fatalf("client read error = %v, want close code %d", err, websocket.CloseTryAgainLater)
	}
}

func TestHostClosesStream(t *testing.T) {
	relay, base := newTestRelay(t, Config{})
	host := connectFirstHost(t, relay, base, "tunnel1", "host-a")
	go func() {
		nc, err := host.Accept(context.Background())
		if err != nil {
			return
		}
		channel, err := nc.Accept()
		if err != nil {
			return
		}
		_, _ = channel.Write([]byte("bye"))
		_ = channel.Close()
	}()

	client := connectClient(t, base, "tunnel1")
	got, err := io.ReadAll(client)
	if err != nil || string(got) != "bye" {
		t.Fatalf("client read %q, %v; want the data followed by a clean EOF", got, err)
	}
}

func TestKeepaliveDropsSilentClient(t *testing.T) {
	relay, base := newTestRelay(t, Config{PingInterval: 40 * time.Millisecond})
	ended := serveEcho(t, connectFirstHost(t, relay, base, "tunnel1", "host-a"))

	// A client that never reads never answers pings, so the relay must give up on it.
	// The host keeps reading and therefore stays connected.
	_, _, err := dial(t, base+ClientPathPrefix+"tunnel1", dialOptions{token: clientToken, subprotocols: []string{ClientSubprotocol}})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-ended:
	case <-time.After(3 * time.Second):
		t.Fatal("the silent client was not dropped")
	}

	// A client that does read keeps working well past the idle timeout.
	client := connectClient(t, base, "tunnel1")
	go func() { _, _ = io.Copy(io.Discard, client) }()
	time.Sleep(300 * time.Millisecond)
	if _, err := client.Write([]byte("still here")); err != nil {
		t.Fatalf("write on a live client: %v", err)
	}
	select {
	case err := <-ended:
		t.Fatalf("the live client was dropped: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
}

func TestCloseDisconnectsHosts(t *testing.T) {
	relay, base := newTestRelay(t, Config{})
	host := connectFirstHost(t, relay, base, "tunnel1", "host-a")

	relay.Close()
	select {
	case <-host.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("the host was not disconnected")
	}
	_, resp, err := dial(t, base+HostPathPrefix+"tunnel1", dialOptions{token: hostToken, subprotocols: []string{HostSubprotocol}})
	if !errors.Is(err, websocket.ErrBadHandshake) || resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("dial after Close: err=%v", err)
	}
}

func TestAccessToken(t *testing.T) {
	cases := map[string]string{
		"tunnel abc":   "abc",
		"Tunnel abc":   "abc",
		"tunnel  abc ": "abc",
		"bearer abc":   "",
		"tunnel":       "",
		"tunnel ":      "",
		"":             "",
	}
	for header, want := range cases {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		if header != "" {
			req.Header.Set("Authorization", header)
		}
		got, ok := AccessToken(req)
		if got != want || ok != (want != "") {
			t.Errorf("AccessToken(%q) = %q, %v; want %q", header, got, ok, want)
		}
	}
}

func TestNewRequiresAuthorizer(t *testing.T) {
	if _, err := New(Config{}); err == nil {
		t.Fatal("New must fail without an Authorizer")
	}
}

// DisconnectHost drops only a host admitted for the named instance, and OnHostChange
// reports every change of a tunnel's host.
func TestDisconnectHostByInstance(t *testing.T) {
	var mu sync.Mutex
	changes := 0
	relay, base := newTestRelay(t, Config{OnHostChange: func(tunnelID string) {
		if tunnelID == "tunnel1" {
			mu.Lock()
			changes++
			mu.Unlock()
		}
	}})
	changed := func() int {
		mu.Lock()
		defer mu.Unlock()
		return changes
	}
	host := connectFirstHost(t, relay, base, "tunnel1", "host-a")
	waitFor(t, "connect reported", func() bool { return changed() == 1 })
	if instance, connected := relay.HostInstance("tunnel1"); !connected || instance != testInstance {
		t.Fatalf("HostInstance = %q, %v", instance, connected)
	}

	// A notice about another instance of the tunnel leaves the host alone.
	relay.DisconnectHost("tunnel1", "instance-0")
	if _, connected := relay.HostInstance("tunnel1"); !connected || host.Err() != nil {
		t.Fatal("a host of another instance was disconnected")
	}

	relay.DisconnectHost("tunnel1", testInstance)
	select {
	case <-host.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("the host was not disconnected")
	}
	if _, connected := relay.HostInstance("tunnel1"); connected {
		t.Error("HostInstance still reports the host")
	}
	// The disconnect is reported once, by DisconnectHost; the connection's own
	// goroutine sees that it is no longer the current host.
	waitFor(t, "disconnect reported", func() bool { return changed() == 2 })
	time.Sleep(50 * time.Millisecond)
	if n := changed(); n != 2 {
		t.Errorf("OnHostChange called %d times, want 2", n)
	}
	relay.DisconnectHost("tunnel1", "")
}
