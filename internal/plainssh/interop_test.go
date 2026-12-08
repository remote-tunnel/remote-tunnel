package plainssh

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// These tests run plainssh against Microsoft's dev-tunnels-ssh, the library the real
// Dev Tunnels hosts and clients are built on. They need Node.js and the npm
// dependencies of testdata/msssh, and are skipped when either is missing:
//
//	cd internal/plainssh/testdata/msssh && npm install

const interopChannelType = "client-ssh-session-stream"

// startMicrosoftPeer launches testdata/msssh/peer.js in the given role ("relay" or
// "host") and returns a TCP connection to it.
func startMicrosoftPeer(t *testing.T, role string) net.Conn {
	t.Helper()
	dir := filepath.Join("testdata", "msssh")
	if _, err := os.Stat(filepath.Join(dir, "node_modules", "@microsoft", "dev-tunnels-ssh")); err != nil {
		t.Skip("interop dependencies not installed; run: cd internal/plainssh/testdata/msssh && npm install")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not found in PATH")
	}

	cmd := exec.CommandContext(testContext(t), node, "peer.js", role)
	cmd.Dir = dir
	if os.Getenv("PEER_TRACE") != "" {
		cmd.Env = append(os.Environ(), "PEER_TRACE=1")
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr lockedBuffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		// Closing stdin asks the peer to exit.
		stdin.Close()
		_ = cmd.Wait()
		if out := strings.TrimSpace(stderr.String()); out != "" && (t.Failed() || testing.Verbose()) {
			t.Logf("peer stderr:\n%s", out)
		}
	})

	line, err := bufio.NewReader(stdout).ReadBytes('\n')
	if err != nil {
		t.Fatalf("reading the peer's port: %v", err)
	}
	var ready struct {
		Port int `json:"port"`
	}
	if err := json.Unmarshal(line, &ready); err != nil || ready.Port == 0 {
		t.Fatalf("unexpected peer output %q: %v", line, err)
	}
	conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", ready.Port))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// echoRoundTrip writes payload to an echoing channel, half-closes it and checks that
// exactly the same bytes come back followed by EOF.
func echoRoundTrip(ch *Channel, payload []byte) error {
	writeErr := make(chan error, 1)
	go func() {
		_, err := ch.Write(payload)
		if err == nil {
			err = ch.CloseWrite()
		}
		writeErr <- err
	}()
	got, err := io.ReadAll(ch)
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

// The Microsoft library plays the relay (SSH server) and plainssh plays the host, as
// the agent will.
func TestInteropWithMicrosoftRelay(t *testing.T) {
	conn := startMicrosoftPeer(t, "relay")
	ctx := testContext(t)

	session, err := Handshake(ctx, conn, Config{Role: RoleClient})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	t.Logf("peer ident: %s", session.PeerIdent())

	nc, err := session.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if nc.Type() != interopChannelType {
		t.Fatalf("channel type = %q", nc.Type())
	}
	ch, err := nc.Accept()
	if err != nil {
		t.Fatal(err)
	}
	// Several windows in each direction, so both sides must return window space.
	if err := echoRoundTrip(ch, randomPayload(t, 5*defaultWindow+4321)); err != nil {
		t.Fatal(err)
	}
	if err := ch.Close(); err != nil {
		t.Fatal(err)
	}
	if err := session.Err(); err != nil {
		t.Fatalf("session failed: %v", err)
	}
}

// The Microsoft library plays the host (SSH client) and plainssh plays the relay, as
// the tunnel server will.
func TestInteropWithMicrosoftHost(t *testing.T) {
	conn := startMicrosoftPeer(t, "host")
	ctx := testContext(t)

	session, err := Handshake(ctx, conn, Config{Role: RoleServer})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	t.Logf("peer ident: %s", session.PeerIdent())

	// The host refuses channel types it does not know.
	_, err = session.OpenChannel(ctx, "bogus", nil)
	var openErr *OpenChannelError
	if !errors.As(err, &openErr) || openErr.Reason != UnknownChannelType {
		t.Fatalf("opening an unknown channel type: %v", err)
	}

	// An unhandled global request is answered with a failure and leaves the session usable.
	ok, _, err := session.SendRequest(ctx, "plainssh-interop-test", true, nil)
	if err != nil || ok {
		t.Fatalf("global request: ok=%v err=%v", ok, err)
	}

	// Two channels at once, as the relay does with two connected clients.
	var wg sync.WaitGroup
	for i := range 2 {
		payload := randomPayload(t, 3*defaultWindow+i)
		wg.Add(1)
		go func() {
			defer wg.Done()
			ch, err := session.OpenChannel(ctx, interopChannelType, nil)
			if err != nil {
				t.Errorf("channel %d: %v", i, err)
				return
			}
			if err := echoRoundTrip(ch, payload); err != nil {
				t.Errorf("channel %d: %v", i, err)
				return
			}
			if err := ch.Close(); err != nil {
				t.Errorf("channel %d: close: %v", i, err)
			}
		}()
	}
	wg.Wait()
	if err := session.Err(); err != nil {
		t.Fatalf("session failed: %v", err)
	}
}
