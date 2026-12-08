package plainssh

import (
	"bufio"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// rawPeer builds packets by hand from RFC 4253 / 4254 without using this package's
// encoder.
// It verifies the wire format, in particular that no NEWKEYS or authentication
// exchange follows a none negotiation.
type rawPeer struct {
	t      *testing.T
	conn   net.Conn
	reader *bufio.Reader
}

func rawUint32(v uint32) []byte {
	return binary.BigEndian.AppendUint32(nil, v)
}

func rawString(s string) []byte {
	return append(rawUint32(uint32(len(s))), s...)
}

func rawJoin(parts ...[]byte) []byte {
	var out []byte
	for _, part := range parts {
		out = append(out, part...)
	}
	return out
}

func rawKexInit(kex string, encryption string) []byte {
	payload := []byte{20}
	payload = append(payload, make([]byte, 16)...) // cookie
	payload = append(payload, rawString(kex)...)
	payload = append(payload, rawString("none")...) // host key
	payload = append(payload, rawString(encryption)...)
	payload = append(payload, rawString(encryption)...)
	// The MAC lists deliberately omit none, as the russh used by the VS Code CLI does.
	// Negotiation must not fail because of it.
	payload = append(payload, rawString("hmac-sha2-256")...)
	payload = append(payload, rawString("hmac-sha2-256")...)
	payload = append(payload, rawString("none")...)
	payload = append(payload, rawString("none")...)
	payload = append(payload, rawString("")...)
	payload = append(payload, rawString("")...)
	payload = append(payload, 0)          // first_kex_packet_follows
	payload = append(payload, 0, 0, 0, 0) // reserved
	return payload
}

func (p *rawPeer) write(payload []byte) {
	p.t.Helper()
	padding := 8 - (5+len(payload))%8
	if padding < 4 {
		padding += 8
	}
	packet := rawUint32(uint32(1 + len(payload) + padding))
	packet = append(packet, byte(padding))
	packet = append(packet, payload...)
	packet = append(packet, make([]byte, padding)...)
	_ = p.conn.SetWriteDeadline(time.Now().Add(testTimeout))
	if _, err := p.conn.Write(packet); err != nil {
		p.t.Fatalf("rawPeer write: %v", err)
	}
}

// read reads one packet and checks its framing: total length aligned to 8, padding
// of at least 4.
func (p *rawPeer) read() []byte {
	p.t.Helper()
	_ = p.conn.SetReadDeadline(time.Now().Add(testTimeout))
	head := make([]byte, 5)
	if _, err := io.ReadFull(p.reader, head); err != nil {
		p.t.Fatalf("rawPeer reading the packet header: %v", err)
	}
	length := binary.BigEndian.Uint32(head)
	padding := int(head[4])
	if (4+length)%8 != 0 || padding < 4 {
		p.t.Fatalf("bad framing: packet length %d, padding %d", length, padding)
	}
	rest := make([]byte, length-1)
	if _, err := io.ReadFull(p.reader, rest); err != nil {
		p.t.Fatalf("rawPeer reading the packet body: %v", err)
	}
	return rest[:len(rest)-padding]
}

func (p *rawPeer) expect(msgType byte) []byte {
	p.t.Helper()
	payload := p.read()
	if payload[0] != msgType {
		p.t.Fatalf("want message %d, got %d (%d bytes)", msgType, payload[0], len(payload))
	}
	return payload[1:]
}

func tcpPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	dialed, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	accepted, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		dialed.Close()
		accepted.Close()
	})
	return dialed, accepted
}

// startRaw runs this package's handshake against a rawPeer in the given role.
func startRaw(t *testing.T, cfg Config, kex, encryption string) (*rawPeer, chan *Session, chan error) {
	t.Helper()
	// A real TCP loopback is used instead of net.Pipe: the test writes and reads from a
	// single goroutine,
	// so it needs kernel buffering to hold replies this package writes synchronously.
	conn, peerConn := tcpPair(t)
	sessions := make(chan *Session, 1)
	errs := make(chan error, 1)
	go func() {
		s, err := Handshake(testContext(t), conn, cfg)
		if err != nil {
			errs <- err
			return
		}
		t.Cleanup(func() { s.Close() })
		sessions <- s
	}()

	peer := &rawPeer{t: t, conn: peerConn, reader: bufio.NewReader(peerConn)}
	_ = peerConn.SetDeadline(time.Now().Add(testTimeout))
	if _, err := peerConn.Write([]byte("SSH-2.0-rawpeer\r\n")); err != nil {
		t.Fatal(err)
	}
	peer.write(rawKexInit(kex, encryption))
	return peer, sessions, errs
}

func (p *rawPeer) finishHandshake() {
	p.t.Helper()
	line, err := p.reader.ReadString('\n')
	if err != nil || line != "SSH-2.0-"+defaultIdent+"\r\n" {
		p.t.Fatalf("version line = %q, %v", line, err)
	}
	body := p.expect(20)
	parser := parser{buf: body}
	parser.take(16)
	var lists []string
	for range 10 {
		lists = append(lists, parser.str())
	}
	follows := parser.bool()
	parser.uint32()
	if parser.err != nil || len(parser.buf) != 0 {
		p.t.Fatalf("parsing KEXINIT: err=%v, %d bytes left over", parser.err, len(parser.buf))
	}
	want := []string{"none", "none", "none", "none", "none", "none", "none", "none", "", ""}
	for i := range want {
		if lists[i] != want[i] {
			p.t.Fatalf("KEXINIT name-list %d = %q, want %q", i, lists[i], want[i])
		}
	}
	if follows {
		p.t.Fatal("first_kex_packet_follows must be false")
	}
}

func TestWireFormatAsClient(t *testing.T) {
	// rawPeer plays the relay, this package plays the host.
	peer, sessions, errs := startRaw(t, Config{Role: RoleClient}, "none,ext-info-s", "none")
	peer.finishHandshake()
	var session *Session
	select {
	case session = <-sessions:
	case err := <-errs:
		t.Fatal(err)
	}
	if session.PeerIdent() != "SSH-2.0-rawpeer" {
		t.Errorf("PeerIdent = %q", session.PeerIdent())
	}

	// The relay opens a client stream. The first packet after the handshake must be the
	// open confirmation, with no NEWKEYS in between.
	peer.write(rawJoin([]byte{90}, rawString("client-ssh-session-stream"),
		rawUint32(7), rawUint32(2<<20), rawUint32(32768)))
	nc, err := session.Accept(testContext(t))
	if err != nil {
		t.Fatal(err)
	}
	ch, err := nc.Accept()
	if err != nil {
		t.Fatal(err)
	}
	confirm := parser{buf: peer.expect(91)}
	recipient, localID, window, maxPacket := confirm.uint32(), confirm.uint32(), confirm.uint32(), confirm.uint32()
	if confirm.err != nil || len(confirm.buf) != 0 {
		t.Fatalf("parsing the open confirmation: %v", confirm.err)
	}
	if recipient != 7 || window != defaultWindow || maxPacket != defaultMaxPacket {
		t.Fatalf("open confirmation: recipient=%d window=%d maxPacket=%d", recipient, window, maxPacket)
	}

	// Data: relay -> host.
	peer.write(rawJoin([]byte{94}, rawUint32(localID), rawString("hello")))
	buf := make([]byte, 16)
	n, err := ch.Read(buf)
	if err != nil || string(buf[:n]) != "hello" {
		t.Fatalf("read %q, %v", buf[:n], err)
	}

	// Data: host -> relay. The recipient id must be the 7 assigned by the relay.
	go func() { _, _ = ch.Write([]byte("world")) }()
	data := parser{buf: peer.expect(94)}
	if id, body := data.uint32(), data.str(); id != 7 || body != "world" || len(data.buf) != 0 {
		t.Fatalf("data packet: recipient=%d body=%q", id, body)
	}

	// Unsupported channel requests get CHANNEL_FAILURE; extended data is dropped and
	// its window returned at once.
	peer.write(rawJoin([]byte{98}, rawUint32(localID), rawString("shell"), []byte{1}))
	if id := binary.BigEndian.Uint32(peer.expect(100)); id != 7 {
		t.Fatalf("CHANNEL_FAILURE recipient = %d", id)
	}
	peer.write(rawJoin([]byte{95}, rawUint32(localID), rawUint32(1), rawString("stderr")))
	adjust := parser{buf: peer.expect(93)}
	if id, delta := adjust.uint32(), adjust.uint32(); id != 7 || delta != 6 {
		t.Fatalf("window adjust: recipient=%d delta=%d", id, delta)
	}

	// The relay sends EOF then CLOSE; the host must answer with a CLOSE.
	peer.write(rawJoin([]byte{96}, rawUint32(localID)))
	if _, err := ch.Read(buf); err != io.EOF {
		t.Fatalf("Read after EOF returned %v", err)
	}
	peer.write(rawJoin([]byte{97}, rawUint32(localID)))
	if id := binary.BigEndian.Uint32(peer.expect(97)); id != 7 {
		t.Fatalf("CLOSE recipient = %d", id)
	}
}

func TestWireFormatAsServer(t *testing.T) {
	// rawPeer plays the host (SSH client), this package plays the relay.
	peer, sessions, errs := startRaw(t, Config{Role: RoleServer}, "none,ext-info-c", "none")
	peer.finishHandshake()
	var session *Session
	select {
	case session = <-sessions:
	case err := <-errs:
		t.Fatal(err)
	}

	// Some client libraries still run the service request and authentication after
	// negotiating none. The relay must let them through.
	peer.write(rawJoin([]byte{5}, rawString("ssh-userauth")))
	if name := (&parser{buf: peer.expect(6)}).str(); name != "ssh-userauth" {
		t.Fatalf("SERVICE_ACCEPT service name = %q", name)
	}
	peer.write(rawJoin([]byte{50}, rawString("tunnel"), rawString("ssh-connection"), rawString("none")))
	peer.expect(52)

	// Global requests without a handler get REQUEST_FAILURE; IGNORE and DEBUG are
	// dropped silently.
	peer.write(rawJoin([]byte{2}, rawString("padding")))
	peer.write(rawJoin([]byte{4}, []byte{0}, rawString("debug"), rawString("")))
	peer.write(rawJoin([]byte{80}, rawString("keepalive@openssh.com"), []byte{1}))
	peer.expect(82)

	// Unknown messages get UNIMPLEMENTED carrying that packet's sequence number.
	// So far the peer has sent six packets (KEXINIT, 5, 50, 2, 4, 80), so the next one
	// has sequence number 6.
	peer.write([]byte{200})
	if seq := binary.BigEndian.Uint32(peer.expect(3)); seq != 6 {
		t.Fatalf("UNIMPLEMENTED sequence number = %d", seq)
	}

	// A re-key from the peer is answered with a KEXINIT and the session stays usable.
	peer.write(rawKexInit("none", "none"))
	peer.expect(20)

	// The relay opens a channel to the host and the host refuses it.
	opened := make(chan error, 1)
	go func() {
		_, err := session.OpenChannel(testContext(t), "client-ssh-session-stream", nil)
		opened <- err
	}()
	open := parser{buf: peer.expect(90)}
	chanType, senderID := open.str(), open.uint32()
	if chanType != "client-ssh-session-stream" || open.uint32() != defaultWindow || open.uint32() != defaultMaxPacket {
		t.Fatalf("CHANNEL_OPEN: type=%q", chanType)
	}
	peer.write(rawJoin([]byte{92}, rawUint32(senderID), rawUint32(2), rawString("busy"), rawString("")))
	if err := <-opened; err == nil || !strings.Contains(err.Error(), "busy") {
		t.Fatalf("OpenChannel returned %v", err)
	}
}

func TestPeerRequiresEncryption(t *testing.T) {
	_, sessions, errs := startRaw(t, Config{Role: RoleServer}, "curve25519-sha256,ext-info-c", "aes256-ctr")
	select {
	case <-sessions:
		t.Fatal("the handshake must fail when the peer does not accept none")
	case err := <-errs:
		if !strings.Contains(err.Error(), "curve25519-sha256") {
			t.Fatalf("the error must include the peer's algorithm list: %v", err)
		}
	}
}

func TestWindowViolationFailsSession(t *testing.T) {
	peer, sessions, errs := startRaw(t, Config{Role: RoleClient}, "none", "none")
	peer.finishHandshake()
	var session *Session
	select {
	case session = <-sessions:
	case err := <-errs:
		t.Fatal(err)
	}

	peer.write(rawJoin([]byte{90}, rawString("client-ssh-session-stream"),
		rawUint32(1), rawUint32(1<<20), rawUint32(32768)))
	nc, err := session.Accept(testContext(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := nc.Accept(); err != nil {
		t.Fatal(err)
	}
	localID := binary.BigEndian.Uint32(peer.expect(91)[4:8])

	// Nobody reads and the window is 1 MiB. One byte beyond a full window is a violation.
	chunk := strings.Repeat("x", 32*1024)
	for range defaultWindow / len(chunk) {
		peer.write(rawJoin([]byte{94}, rawUint32(localID), rawString(chunk)))
	}
	if session.Err() != nil {
		t.Fatalf("a completely used window must not be an error: %v", session.Err())
	}
	peer.write(rawJoin([]byte{94}, rawUint32(localID), rawString("y")))
	select {
	case <-session.Done():
		if !strings.Contains(session.Err().Error(), "flow control window") {
			t.Fatalf("session error = %v", session.Err())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the session must end after a window violation")
	}
}

func TestDisconnectFromPeer(t *testing.T) {
	peer, sessions, errs := startRaw(t, Config{Role: RoleClient}, "none", "none")
	peer.finishHandshake()
	var session *Session
	select {
	case session = <-sessions:
	case err := <-errs:
		t.Fatal(err)
	}
	peer.write(rawJoin([]byte{1}, rawUint32(11), rawString("bye"), rawString("")))
	select {
	case <-session.Done():
		if !strings.Contains(session.Err().Error(), "bye") {
			t.Fatalf("session error = %v", session.Err())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the session must end after a DISCONNECT")
	}
}
