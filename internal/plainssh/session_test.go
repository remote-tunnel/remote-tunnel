package plainssh

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

const testTimeout = 10 * time.Second

func testContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), testTimeout)
	t.Cleanup(cancel)
	return ctx
}

// newPair establishes a session pair over net.Pipe. net.Pipe is unbuffered, so any
// write-before-read assumption hangs here,
// which exposes deadlocks in the handshake and reply paths.
func newPair(t *testing.T, clientCfg, serverCfg Config) (client, server *Session) {
	t.Helper()
	ctx := testContext(t)
	clientConn, serverConn := net.Pipe()
	clientCfg.Role, serverCfg.Role = RoleClient, RoleServer

	var wg sync.WaitGroup
	var clientErr, serverErr error
	wg.Add(2)
	go func() {
		defer wg.Done()
		client, clientErr = Handshake(ctx, clientConn, clientCfg)
	}()
	go func() {
		defer wg.Done()
		server, serverErr = Handshake(ctx, serverConn, serverCfg)
	}()
	wg.Wait()
	if clientErr != nil || serverErr != nil {
		t.Fatalf("handshake failed: client=%v server=%v", clientErr, serverErr)
	}
	t.Cleanup(func() {
		client.Close()
		server.Close()
	})
	return client, server
}

// openPair has the server open a channel to the client, like the relay opening a
// client stream to the host.
func openPair(t *testing.T, client, server *Session) (clientSide, serverSide *Channel) {
	t.Helper()
	ctx := testContext(t)
	accepted := make(chan *Channel, 1)
	go func() {
		nc, err := client.Accept(ctx)
		if err != nil {
			t.Errorf("Accept: %v", err)
			accepted <- nil
			return
		}
		ch, err := nc.Accept()
		if err != nil {
			t.Errorf("NewChannel.Accept: %v", err)
		}
		accepted <- ch
	}()
	serverSide, err := server.OpenChannel(ctx, "client-ssh-session-stream", nil)
	if err != nil {
		t.Fatalf("OpenChannel: %v", err)
	}
	clientSide = <-accepted
	if clientSide == nil {
		t.FailNow()
	}
	return clientSide, serverSide
}

func TestHandshake(t *testing.T) {
	client, server := newPair(t, Config{Ident: "agent_1"}, Config{})
	if got := server.PeerIdent(); got != "SSH-2.0-agent_1" {
		t.Errorf("version line seen by the server = %q", got)
	}
	if got := client.PeerIdent(); got != "SSH-2.0-"+defaultIdent {
		t.Errorf("version line seen by the client = %q", got)
	}
	if client.Err() != nil || server.Err() != nil {
		t.Errorf("sessions must have no error after the handshake: %v / %v", client.Err(), server.Err())
	}
}

func TestChannelRoundTrip(t *testing.T) {
	client, server := newPair(t, Config{}, Config{})
	clientSide, serverSide := openPair(t, client, server)

	if clientSide.Type() != "client-ssh-session-stream" {
		t.Errorf("channel type = %q", clientSide.Type())
	}

	if _, err := serverSide.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 16)
	n, err := clientSide.Read(buf)
	if err != nil || string(buf[:n]) != "ping" {
		t.Fatalf("client read %q, %v", buf[:n], err)
	}

	if _, err := clientSide.Write([]byte("pong")); err != nil {
		t.Fatal(err)
	}
	n, err = serverSide.Read(buf)
	if err != nil || string(buf[:n]) != "pong" {
		t.Fatalf("server read %q, %v", buf[:n], err)
	}

	// Half-close: the server stops writing, the client reads EOF but can still write back.
	if err := serverSide.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if _, err := clientSide.Read(buf); err != io.EOF {
		t.Fatalf("Read after EOF returned %v", err)
	}
	if _, err := serverSide.Write([]byte("x")); err != io.ErrClosedPipe {
		t.Fatalf("Write after CloseWrite returned %v", err)
	}
	if _, err := clientSide.Write([]byte("late")); err != nil {
		t.Fatal(err)
	}
	n, err = serverSide.Read(buf)
	if err != nil || string(buf[:n]) != "late" {
		t.Fatalf("server read %q, %v", buf[:n], err)
	}

	// Close: the peer reads EOF, writes return ErrClosedPipe, and both sides drop the
	// channel from their tables.
	if err := clientSide.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := serverSide.Read(buf); err != io.EOF {
		t.Fatalf("Read after the peer closed returned %v", err)
	}
	if _, err := serverSide.Write([]byte("x")); err != io.ErrClosedPipe {
		t.Fatalf("Write after the peer closed returned %v", err)
	}
	waitFor(t, "channels removed from both sessions", func() bool {
		return client.lookup(clientSide.localID) == nil && server.lookup(serverSide.localID) == nil
	})
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for: %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestRejectChannel(t *testing.T) {
	client, server := newPair(t, Config{}, Config{})
	ctx := testContext(t)
	go func() {
		nc, err := client.Accept(ctx)
		if err != nil {
			return
		}
		if nc.Type() != "bogus" || string(nc.ExtraData()) != "extra" {
			t.Errorf("incoming channel: type=%q extra=%q", nc.Type(), nc.ExtraData())
		}
		if err := nc.Reject(UnknownChannelType, "no such type"); err != nil {
			t.Errorf("Reject: %v", err)
		}
		if _, err := nc.Accept(); err != errAlreadyDecided {
			t.Errorf("deciding twice returned %v", err)
		}
	}()

	_, err := server.OpenChannel(ctx, "bogus", []byte("extra"))
	var openErr *OpenChannelError
	if !errors.As(err, &openErr) {
		t.Fatalf("OpenChannel returned %v", err)
	}
	if openErr.Reason != UnknownChannelType || openErr.Message != "no such type" {
		t.Errorf("rejection = %+v", openErr)
	}
	server.mu.Lock()
	left := len(server.channels)
	server.mu.Unlock()
	if left != 0 {
		t.Errorf("rejected channel still registered: %d", left)
	}
}

func TestFlowControl(t *testing.T) {
	client, server := newPair(t, Config{}, Config{})
	clientSide, serverSide := openPair(t, client, server)

	payload := make([]byte, 5*defaultWindow+12345)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(payload)

	written := make(chan error, 1)
	go func() {
		_, err := serverSide.Write(payload)
		if err == nil {
			err = serverSide.CloseWrite()
		}
		written <- err
	}()

	// With no reader, the writer must stop after exactly one window.
	select {
	case err := <-written:
		t.Fatalf("Write must not complete without a reader: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	clientSide.mu.Lock()
	buffered := clientSide.buf.Len()
	clientSide.mu.Unlock()
	if buffered != defaultWindow {
		t.Fatalf("receiver buffered %d bytes, want exactly one window of %d", buffered, defaultWindow)
	}

	hash := sha256.New()
	// Read with a small odd-sized buffer to exercise the window-return boundaries.
	if _, err := io.CopyBuffer(hash, readerOnly{clientSide}, make([]byte, 7001)); err != nil {
		t.Fatal(err)
	}
	if err := <-written; err != nil {
		t.Fatal(err)
	}
	if got := hash.Sum(nil); !bytes.Equal(got, want[:]) {
		t.Fatal("received data differs from what was sent")
	}
}

// readerOnly hides WriterTo/ReaderFrom from io.CopyBuffer so the small buffer is
// really used.
type readerOnly struct{ io.Reader }

func TestConcurrentChannels(t *testing.T) {
	client, server := newPair(t, Config{}, Config{})
	ctx := testContext(t)
	const channels = 16

	// Client side: every channel echoes what it receives.
	go func() {
		for {
			nc, err := client.Accept(ctx)
			if err != nil {
				return
			}
			ch, err := nc.Accept()
			if err != nil {
				return
			}
			go func() {
				_, _ = io.Copy(ch, ch)
				_ = ch.Close()
			}()
		}
	}()

	var wg sync.WaitGroup
	for i := range channels {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ch, err := server.OpenChannel(ctx, "client-ssh-session-stream", nil)
			if err != nil {
				t.Errorf("channel %d: OpenChannel: %v", i, err)
				return
			}
			payload := make([]byte, 300*1024+i)
			_, _ = rand.Read(payload)
			go func() {
				_, _ = ch.Write(payload)
				_ = ch.CloseWrite()
			}()
			got, err := io.ReadAll(ch)
			if err != nil || !bytes.Equal(got, payload) {
				t.Errorf("channel %d: echo mismatch (%d/%d bytes, err=%v)", i, len(got), len(payload), err)
			}
		}()
	}
	wg.Wait()
}

func TestSessionCloseUnblocksChannels(t *testing.T) {
	client, server := newPair(t, Config{}, Config{})
	clientSide, serverSide := openPair(t, client, server)

	readErr := make(chan error, 1)
	go func() {
		_, err := clientSide.Read(make([]byte, 1))
		readErr <- err
	}()
	writeErr := make(chan error, 1)
	go func() {
		// More than one window with no reader on the other side: this must block on
		// flow control.
		_, err := clientSide.Write(make([]byte, 2*defaultWindow))
		writeErr <- err
	}()
	time.Sleep(100 * time.Millisecond)

	client.Close()
	for name, ch := range map[string]chan error{"Read": readErr, "Write": writeErr} {
		select {
		case err := <-ch:
			if !errors.Is(err, ErrSessionClosed) {
				t.Errorf("%s returned %v", name, err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%s did not return after the session closed", name)
		}
	}

	// The peer sees the connection drop, so its channels must fail too.
	select {
	case <-server.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("the peer session did not end")
	}
	if _, err := serverSide.Write([]byte("x")); err == nil {
		t.Error("Write must fail after the session ended")
	}
	if _, err := server.OpenChannel(testContext(t), "x", nil); err == nil {
		t.Error("OpenChannel must fail after the session ended")
	}
}

func TestGlobalRequest(t *testing.T) {
	client, server := newPair(t, Config{}, Config{
		GlobalRequest: func(name string, payload []byte) (bool, []byte) {
			if name == "echo" {
				return true, payload
			}
			return false, nil
		},
	})
	ctx := testContext(t)

	ok, reply, err := client.SendRequest(ctx, "echo", true, []byte("abc"))
	if err != nil || !ok || string(reply) != "abc" {
		t.Fatalf("echo: ok=%v reply=%q err=%v", ok, reply, err)
	}
	ok, _, err = client.SendRequest(ctx, "keepalive@openssh.com", true, nil)
	if err != nil || ok {
		t.Fatalf("an unknown request must be answered with failure: ok=%v err=%v", ok, err)
	}
	// The client has no handler configured, so every request fails.
	ok, _, err = server.SendRequest(ctx, "echo", true, nil)
	if err != nil || ok {
		t.Fatalf("a request without a handler must be answered with failure: ok=%v err=%v", ok, err)
	}
	if _, _, err := client.SendRequest(ctx, "notify", false, nil); err != nil {
		t.Fatal(err)
	}
}

func TestOpenChannelCancelled(t *testing.T) {
	client, server := newPair(t, Config{}, Config{})

	ctx, cancel := context.WithCancel(testContext(t))
	opened := make(chan error, 1)
	go func() {
		_, err := server.OpenChannel(ctx, "client-ssh-session-stream", nil)
		opened <- err
	}()
	nc, err := client.Accept(testContext(t))
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	if err := <-opened; !errors.Is(err, context.Canceled) {
		t.Fatalf("OpenChannel returned %v", err)
	}

	// The peer accepts only now. The opener no longer wants the channel, so it must be
	// closed right away.
	ch, err := nc.Accept()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ch.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("Read on the abandoned channel returned %v", err)
	}
	waitFor(t, "abandoned channel removed on both sides", func() bool {
		server.mu.Lock()
		defer server.mu.Unlock()
		return len(server.channels) == 0
	})
}

func TestHandshakeCancelled(t *testing.T) {
	conn, peer := net.Pipe()
	defer peer.Close()
	// The peer reads but never answers, so the handshake keeps waiting for its version line.
	go func() { _, _ = io.Copy(io.Discard, peer) }()

	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	_, err := Handshake(ctx, conn, Config{Role: RoleClient})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Handshake returned %v", err)
	}
	if _, err := conn.Write([]byte("x")); err == nil {
		t.Error("the connection must be closed after a failed handshake")
	}
}

func TestPendingChannelsLimit(t *testing.T) {
	client, server := newPair(t, Config{}, Config{})
	ctx := testContext(t)

	// The client never calls Accept. The first maxPendingChannels opens stay pending and
	// any further one is rejected.
	for range maxPendingChannels {
		go func() { _, _ = server.OpenChannel(ctx, "x", nil) }()
	}
	waitFor(t, "pending channels reach the limit", func() bool { return len(client.incoming) == maxPendingChannels })

	_, err := server.OpenChannel(ctx, "x", nil)
	var openErr *OpenChannelError
	if !errors.As(err, &openErr) || openErr.Reason != ResourceShortage {
		t.Fatalf("a channel beyond the limit must be rejected for resource shortage: %v", err)
	}
}

func TestIdentLineErrors(t *testing.T) {
	cases := map[string]string{
		"old protocol version":  "SSH-1.5-old\r\n",
		"version line too long": "SSH-2.0-" + strings.Repeat("a", 300) + "\r\n",
		"banner only":           strings.Repeat("hello\r\n", maxBannerLines+1),
	}
	for name, greeting := range cases {
		t.Run(name, func(t *testing.T) {
			conn, peer := net.Pipe()
			defer peer.Close()
			go func() {
				go func() { _, _ = io.Copy(io.Discard, peer) }()
				_, _ = peer.Write([]byte(greeting))
			}()
			if _, err := Handshake(testContext(t), conn, Config{Role: RoleClient}); err == nil {
				t.Fatal("the handshake must fail")
			}
		})
	}
}
