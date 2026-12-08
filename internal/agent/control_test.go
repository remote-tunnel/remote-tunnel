package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/remote-tunnel/remote-tunnel/internal/controlproto"
)

const testCommit = "0123456789abcdef0123456789abcdef01234567"

// fakeLauncher hands out a fixed socket and records what it was asked for.
type fakeLauncher struct {
	socket string
	err    error

	mu       sync.Mutex
	requests []ServerRequest
}

func (f *fakeLauncher) Ensure(_ context.Context, request ServerRequest) (string, error) {
	f.mu.Lock()
	f.requests = append(f.requests, request)
	f.mu.Unlock()
	if request.Log != nil {
		request.Log("installing")
	}
	return f.socket, f.err
}

func (f *fakeLauncher) last(t *testing.T) ServerRequest {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.requests) == 0 {
		t.Fatal("the launcher was not called")
	}
	return f.requests[len(f.requests)-1]
}

// startUnixServer listens on a unix socket in a short temporary directory and runs
// handle for every connection.
func startUnixServer(t *testing.T, handle func(net.Conn)) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "vst")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "s.sock")
	listener, err := net.Listen("unix", path)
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
				handle(conn)
			}()
		}
	}()
	return path
}

func echo(conn net.Conn) {
	_, _ = io.Copy(conn, conn)
}

// controlClient is the client side of the control protocol, as an editor extension
// would implement it.
type controlClient struct {
	t    *testing.T
	conn *controlproto.Conn

	mu      sync.Mutex
	nextID  uint32
	pending map[uint32]chan *controlproto.Message

	notifications chan *controlproto.Message
}

func newControlClient(t *testing.T, stream io.ReadWriter) *controlClient {
	t.Helper()
	c := &controlClient{
		t:             t,
		conn:          controlproto.NewConn(stream),
		pending:       make(map[uint32]chan *controlproto.Message),
		notifications: make(chan *controlproto.Message, 4096),
	}
	go func() {
		defer close(c.notifications)
		for {
			message, err := c.conn.Read()
			if err != nil {
				return
			}
			if message.Method != "" {
				c.notifications <- message
				continue
			}
			c.mu.Lock()
			waiter := c.pending[*message.ID]
			delete(c.pending, *message.ID)
			c.mu.Unlock()
			if waiter != nil {
				waiter <- message
			}
		}
	}()
	return c
}

// call sends a request and decodes its result. A failure reported by the host comes
// back as a *controlproto.ResponseError.
func (c *controlClient) call(method string, params, result any) error {
	c.t.Helper()
	c.mu.Lock()
	c.nextID++
	id := c.nextID
	waiter := make(chan *controlproto.Message, 1)
	c.pending[id] = waiter
	c.mu.Unlock()
	if err := c.conn.Request(id, method, params); err != nil {
		return err
	}
	select {
	case response := <-waiter:
		if response.Error != nil {
			return response.Error
		}
		if result != nil {
			return controlproto.Unmarshal(response.Result, result)
		}
		return nil
	case <-time.After(testTimeout):
		return errors.New("timed out waiting for the response to " + method)
	}
}

// next returns the next notification, which must be of the given method.
func (c *controlClient) next(method string, into any) {
	c.t.Helper()
	select {
	case message, ok := <-c.notifications:
		if !ok {
			c.t.Fatalf("the connection closed while waiting for %s", method)
		}
		if message.Method != method || message.ID != nil {
			c.t.Fatalf("got notification %q (id %v), want %q", message.Method, message.ID, method)
		}
		if into != nil {
			if err := controlproto.Unmarshal(message.Params, into); err != nil {
				c.t.Fatal(err)
			}
		}
	case <-time.After(testTimeout):
		c.t.Fatalf("timed out waiting for a %s notification", method)
	}
}

// receive collects servermsg bodies for a socket id until size bytes have arrived.
func (c *controlClient) receive(socketID uint16, size int) []byte {
	c.t.Helper()
	var got []byte
	for len(got) < size {
		var message controlproto.ServerMessage
		c.next(controlproto.MethodServerMsg, &message)
		if message.SocketID != socketID {
			c.t.Fatalf("got data for socket %d, want %d", message.SocketID, socketID)
		}
		got = append(got, message.Body...)
	}
	return got
}

func (c *controlClient) send(socketID uint16, body []byte) {
	c.t.Helper()
	if err := c.conn.Notify(controlproto.MethodServerMsg, controlproto.ServerMessage{SocketID: socketID, Body: body}); err != nil {
		c.t.Fatal(err)
	}
}

func serveParams(socketID uint16) controlproto.ServeParams {
	commit := testCommit
	return controlproto.ServeParams{SocketID: socketID, CommitID: &commit, Quality: "stable", Extensions: []string{}}
}

// startControlSession runs a control session against a launcher and returns the client
// side, with the version announcement already consumed.
func startControlSession(t *testing.T, launcher ServerLauncher) *controlClient {
	t.Helper()
	clientSide, hostSide := net.Pipe()
	t.Cleanup(func() { clientSide.Close() })
	go serveControl(quietLogger(), launcher, testTunnelID, hostSide)
	client := newControlClient(t, clientSide)

	var announced controlproto.VersionInfo
	client.next(controlproto.MethodVersion, &announced)
	if announced.Version != ident || announced.ProtocolVersion != controlproto.ProtocolVersion {
		t.Fatalf("announced version = %+v", announced)
	}
	return client
}

func responseMessage(err error) string {
	var failure *controlproto.ResponseError
	if errors.As(err, &failure) && failure.Code == controlproto.ErrorCodeFailure {
		return failure.Message
	}
	return ""
}

func TestControlBasicMethods(t *testing.T) {
	client := startControlSession(t, &fakeLauncher{})

	if err := client.call(controlproto.MethodPing, controlproto.Empty{}, nil); err != nil {
		t.Errorf("ping: %v", err)
	}
	var version controlproto.VersionInfo
	if err := client.call(controlproto.MethodVersion, controlproto.Empty{}, &version); err != nil || version.ProtocolVersion != controlproto.ProtocolVersion {
		t.Errorf("version: %+v, %v", version, err)
	}
	var hostname controlproto.HostnameResult
	want, _ := os.Hostname()
	if err := client.call(controlproto.MethodGetHostname, controlproto.Empty{}, &hostname); err != nil || hostname.Value != want {
		t.Errorf("gethostname: %+v, %v", hostname, err)
	}
	// The CLI answers an unknown method with this exact message.
	if got := responseMessage(client.call("spawn", controlproto.Empty{}, nil)); got != "Method not found: spawn" {
		t.Errorf("unknown method error = %q", got)
	}
	// An unknown notification is ignored and does not disturb the session.
	if err := client.conn.Notify("no-such-notification", controlproto.Empty{}); err != nil {
		t.Fatal(err)
	}
	if err := client.call(controlproto.MethodPing, controlproto.Empty{}, nil); err != nil {
		t.Errorf("ping after an unknown notification: %v", err)
	}
}

func TestControlServeBridgesToTheServer(t *testing.T) {
	launcher := &fakeLauncher{socket: startUnixServer(t, echo)}
	client := startControlSession(t, launcher)

	if err := client.call(controlproto.MethodServe, serveParams(1), nil); err != nil {
		t.Fatalf("serve: %v", err)
	}
	var log controlproto.ServerLog
	client.next(controlproto.MethodServerLog, &log)
	if log.Line != "installing" {
		t.Errorf("server log line = %q", log.Line)
	}
	// Without a preference from the client, the token is derived from the tunnel id,
	// which is how a client knows it without being told.
	request := launcher.last(t)
	if request.Commit != testCommit || request.Quality != "stable" || request.ConnectionToken != controlproto.ConnectionToken(testTunnelID) {
		t.Errorf("launcher request = %+v", request)
	}

	client.send(1, []byte("hello"))
	if got := client.receive(1, 5); string(got) != "hello" {
		t.Errorf("echo = %q", got)
	}

	// A payload much larger than one bridge buffer arrives complete and in order.
	payload := randomPayload(t, 1<<20+3)
	go func() {
		for offset := 0; offset < len(payload); offset += 50_000 {
			client.send(1, payload[offset:min(offset+50_000, len(payload))])
		}
	}()
	if got := client.receive(1, len(payload)); !bytes.Equal(got, payload) {
		t.Error("the large payload came back different")
	}

	// A second socket on the same control connection is independent of the first.
	if err := client.call(controlproto.MethodServe, serveParams(2), nil); err != nil {
		t.Fatalf("second serve: %v", err)
	}
	client.next(controlproto.MethodServerLog, nil)
	client.send(2, []byte("two"))
	client.send(1, []byte("one"))
	seen := map[uint16]string{}
	for len(seen[1]) < 3 || len(seen[2]) < 3 {
		var message controlproto.ServerMessage
		client.next(controlproto.MethodServerMsg, &message)
		seen[message.SocketID] += string(message.Body)
	}
	if seen[1] != "one" || seen[2] != "two" {
		t.Errorf("per-socket echoes = %v", seen)
	}
}

func TestControlServePassesClientChoices(t *testing.T) {
	launcher := &fakeLauncher{socket: startUnixServer(t, echo)}
	client := startControlSession(t, launcher)

	params := serveParams(1)
	token := "client-chosen-token"
	params.ConnectionToken = &token
	params.Version, params.Release = "1.143.1", "25100"
	if err := client.call(controlproto.MethodServe, params, nil); err != nil {
		t.Fatal(err)
	}
	request := launcher.last(t)
	if request.ConnectionToken != token || request.Version != "1.143.1" || request.Release != "25100" {
		t.Errorf("launcher request = %+v", request)
	}
}

func TestControlServeRefusals(t *testing.T) {
	launcher := &fakeLauncher{socket: startUnixServer(t, echo)}
	client := startControlSession(t, launcher)

	compressed := serveParams(1)
	compressed.Compress = true
	if got := responseMessage(client.call(controlproto.MethodServe, compressed, nil)); !strings.Contains(got, "not supported") {
		t.Errorf("compressed serve error = %q", got)
	}
	noCommit := serveParams(1)
	noCommit.CommitID = nil
	if got := responseMessage(client.call(controlproto.MethodServe, noCommit, nil)); !strings.Contains(got, "commit_id") {
		t.Errorf("serve without a commit error = %q", got)
	}
	if got := responseMessage(client.call(controlproto.MethodServerMsg, controlproto.ServerMessage{SocketID: 9, Body: []byte("x")}, nil)); !strings.Contains(got, "socket id 9") {
		t.Errorf("servermsg to an unattached socket error = %q", got)
	}

	if err := client.call(controlproto.MethodServe, serveParams(1), nil); err != nil {
		t.Fatal(err)
	}
	client.next(controlproto.MethodServerLog, nil)
	if got := responseMessage(client.call(controlproto.MethodServe, serveParams(1), nil)); !strings.Contains(got, "already in use") {
		t.Errorf("duplicate socket id error = %q", got)
	}
	client.next(controlproto.MethodServerLog, nil)

	// The refusals leave the attached socket working.
	client.send(1, []byte("ok"))
	if got := client.receive(1, 2); string(got) != "ok" {
		t.Errorf("echo after refusals = %q", got)
	}
}

func TestControlServeReportsLauncherFailure(t *testing.T) {
	client := startControlSession(t, &fakeLauncher{err: errors.New("download failed: status 404")})
	err := client.call(controlproto.MethodServe, serveParams(1), nil)
	if got := responseMessage(err); got != "download failed: status 404" {
		t.Errorf("serve error = %q (%v)", got, err)
	}

	unreachable := startControlSession(t, &fakeLauncher{socket: filepath.Join(t.TempDir(), "missing.sock")})
	if got := responseMessage(unreachable.call(controlproto.MethodServe, serveParams(1), nil)); !strings.Contains(got, "connecting to the server") {
		t.Errorf("serve with an unreachable socket error = %q", got)
	}
}

// blockingLauncher holds Ensure until released and records whether its context was
// cancelled meanwhile.
type blockingLauncher struct {
	socket    string
	started   chan struct{}
	release   chan struct{}
	cancelled chan bool
}

func (b *blockingLauncher) Ensure(ctx context.Context, _ ServerRequest) (string, error) {
	close(b.started)
	<-b.release
	b.cancelled <- ctx.Err() != nil
	return b.socket, nil
}

func TestControlInstallOutlivesTheConnection(t *testing.T) {
	launcher := &blockingLauncher{
		socket:    startUnixServer(t, echo),
		started:   make(chan struct{}),
		release:   make(chan struct{}),
		cancelled: make(chan bool, 1),
	}
	clientSide, hostSide := net.Pipe()
	go serveControl(quietLogger(), launcher, testTunnelID, hostSide)
	client := newControlClient(t, clientSide)
	client.next(controlproto.MethodVersion, nil)
	go func() { _ = client.call(controlproto.MethodServe, serveParams(1), nil) }()
	<-launcher.started

	// The client gives up while the server is still installing.
	clientSide.Close()
	time.Sleep(50 * time.Millisecond)
	close(launcher.release)
	select {
	case cancelled := <-launcher.cancelled:
		if cancelled {
			t.Fatal("the installation was cancelled when the requesting client left")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Ensure did not return")
	}
}

func TestControlAnnouncesServerClose(t *testing.T) {
	socket := startUnixServer(t, func(conn net.Conn) {
		_, _ = conn.Write([]byte("bye"))
	})
	client := startControlSession(t, &fakeLauncher{socket: socket})
	if err := client.call(controlproto.MethodServe, serveParams(5), nil); err != nil {
		t.Fatal(err)
	}
	client.next(controlproto.MethodServerLog, nil)
	if got := client.receive(5, 3); string(got) != "bye" {
		t.Errorf("data before close = %q", got)
	}
	var closed controlproto.ServerClosed
	client.next(controlproto.MethodServerClose, &closed)
	if closed.SocketID != 5 {
		t.Errorf("serverclose socket id = %d", closed.SocketID)
	}
	// The id is free again.
	if err := client.call(controlproto.MethodServe, serveParams(5), nil); err != nil {
		t.Errorf("serve on a closed socket id: %v", err)
	}
}

func TestControlDisconnectClosesServerConnections(t *testing.T) {
	serverSawEOF := make(chan struct{}, 1)
	socket := startUnixServer(t, func(conn net.Conn) {
		_, _ = io.Copy(io.Discard, conn)
		serverSawEOF <- struct{}{}
	})
	clientSide, hostSide := net.Pipe()
	go serveControl(quietLogger(), &fakeLauncher{socket: socket}, testTunnelID, hostSide)
	client := newControlClient(t, clientSide)
	client.next(controlproto.MethodVersion, nil)
	if err := client.call(controlproto.MethodServe, serveParams(1), nil); err != nil {
		t.Fatal(err)
	}

	clientSide.Close()
	select {
	case <-serverSawEOF:
	case <-time.After(3 * time.Second):
		t.Fatal("the server connection stayed open after the client left")
	}
}

// TestControlOverTheTunnel reaches the control port the way a real client does: through
// the tunnel server and the agent's end-to-end encrypted session.
func TestControlOverTheTunnel(t *testing.T) {
	baseURL := startServer(t)
	launcher := &fakeLauncher{socket: startUnixServer(t, echo)}

	host, err := New(Config{
		ServerURL:    baseURL,
		UserToken:    testUserToken,
		TunnelID:     testTunnelID,
		Servers:      launcher,
		PingInterval: -1,
		ReconnectMin: 10 * time.Millisecond,
		Logger:       quietLogger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = host.Run(ctx) }()
	if err := host.WaitOnline(testContext(t)); err != nil {
		t.Fatal(err)
	}

	tunnelClient, err := connectClient(t, baseURL)
	if err != nil {
		t.Fatal(err)
	}
	// The control port is announced like any other port.
	select {
	case port := <-tunnelClient.announced:
		if port != controlproto.Port {
			t.Fatalf("announced port %d, want the control port %d", port, controlproto.Port)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the control port was not announced")
	}

	channel, err := tunnelClient.open("forwarded-tcpip", controlproto.Port)
	if err != nil {
		t.Fatal(err)
	}
	client := newControlClient(t, channel)
	client.next(controlproto.MethodVersion, nil)
	if err := client.call(controlproto.MethodServe, serveParams(1), nil); err != nil {
		t.Fatalf("serve over the tunnel: %v", err)
	}
	client.next(controlproto.MethodServerLog, nil)
	payload := randomPayload(t, 300_000)
	go client.send(1, payload)
	if got := client.receive(1, len(payload)); !bytes.Equal(got, payload) {
		t.Error("data through the tunnel came back different")
	}
	if launcher.last(t).ConnectionToken != controlproto.ConnectionToken(testTunnelID) {
		t.Errorf("launcher request = %+v", launcher.last(t))
	}
	fmt.Fprint(io.Discard, channel)
}
