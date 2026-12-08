// Package plainssh implements an unencrypted subset of the SSH connection protocol,
// used as a multiplexer on top of an existing reliable connection.
//
// This is the SSH that runs between a host and the relay in the Dev Tunnels V1
// protocol: both sides negotiate the key exchange algorithm "none" in KEXINIT, then go
// straight to the channel layer without sending NEWKEYS or authenticating a user.
// The behavior mirrors SshSessionConfiguration(false) in Microsoft's dev-tunnels-ssh.
// Confidentiality and authentication are provided by the outer TLS WebSocket and the
// tunnel access token, not by this layer.
//
// The agent connects to the relay as RoleClient; the relay accepts hosts as RoleServer.
package plainssh

import (
	"bufio"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
)

// Role is the local side's role in the SSH session.
type Role int

const (
	RoleClient Role = iota
	RoleServer
)

const (
	defaultIdent = "vstunnel_0.1"
	algoNone     = "none"

	maxIdentLineLength = 255
	maxBannerLines     = 50
	// Maximum number of peer-initiated channels waiting for Accept; further opens are
	// rejected.
	maxPendingChannels = 64
	// Maximum number of queued control messages produced by the read loop. Exceeding it
	// means the peer sends without ever reading.
	maxControlQueue = 4096
)

// ErrSessionClosed reports that the session was closed locally.
var ErrSessionClosed = errors.New("plainssh: session closed")

// Config holds the parameters for establishing a session.
type Config struct {
	Role Role
	// Ident is the software identifier that follows "SSH-2.0-" in the version line.
	// Empty selects the default.
	Ident string
	// GlobalRequest handles global requests from the peer. A nil handler or ok=false
	// replies with failure.
	// It is called synchronously on the read loop and must not block.
	GlobalRequest func(name string, payload []byte) (ok bool, reply []byte)
}

type requestReply struct {
	ok      bool
	payload []byte
}

// Session is an established session. All methods are safe for concurrent use.
type Session struct {
	conn      io.ReadWriteCloser
	reader    *bufio.Reader
	cfg       Config
	peerIdent string
	inSeq     uint32 // packets received so far; read loop only

	writeMu sync.Mutex // guards writes to conn

	mu       sync.Mutex
	channels map[uint32]*Channel
	nextID   uint32

	incoming chan *NewChannel

	reqMu   sync.Mutex // keeps global requests queued in the order they are sent
	replies []chan requestReply

	ctlMu     sync.Mutex
	ctlCond   *sync.Cond
	ctlQueue  [][]byte
	ctlClosed bool

	done      chan struct{}
	closeOnce sync.Once
	err       error
}

// Handshake performs the version exchange and algorithm negotiation on conn and
// returns a ready session.
// ctx only bounds the handshake; cancelling it closes conn.
func Handshake(ctx context.Context, conn io.ReadWriteCloser, cfg Config) (*Session, error) {
	if cfg.Ident == "" {
		cfg.Ident = defaultIdent
	}
	s := &Session{
		conn:     conn,
		reader:   bufio.NewReader(conn),
		cfg:      cfg,
		channels: make(map[uint32]*Channel),
		incoming: make(chan *NewChannel, maxPendingChannels),
		done:     make(chan struct{}),
	}
	s.ctlCond = sync.NewCond(&s.ctlMu)

	stop := context.AfterFunc(ctx, func() { conn.Close() })
	err := s.handshake()
	if !stop() {
		// ctx was cancelled and has closed conn, so its error wins.
		err = ctx.Err()
	}
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("plainssh: handshake failed: %w", err)
	}

	go s.readLoop()
	go s.controlLoop()
	return s, nil
}

func (s *Session) handshake() error {
	kexInit, err := buildKexInit()
	if err != nil {
		return err
	}
	// Send and receive concurrently: the peer also writes before it reads, so doing
	// both in sequence deadlocks on an unbuffered transport.
	sendErr := make(chan error, 1)
	go func() {
		if _, err := io.WriteString(s.conn, "SSH-2.0-"+s.cfg.Ident+"\r\n"); err != nil {
			sendErr <- err
			return
		}
		sendErr <- writePacket(s.conn, kexInit)
	}()

	recvErr := s.receiveHandshake()
	if recvErr != nil {
		// Unblock the sender if it is still stuck in a write.
		s.conn.Close()
	}
	if err := <-sendErr; err != nil && recvErr == nil {
		return err
	}
	return recvErr
}

func (s *Session) receiveHandshake() error {
	ident, err := readIdent(s.reader)
	if err != nil {
		return err
	}
	s.peerIdent = ident

	for {
		payload, err := s.nextPacket()
		if err != nil {
			return err
		}
		switch payload[0] {
		case msgIgnore, msgDebug:
			continue
		case msgDisconnect:
			return parseDisconnect(payload)
		case msgKexInit:
			guessFollows, err := checkKexInit(payload)
			if err != nil {
				return err
			}
			if guessFollows {
				// The peer optimistically sent a first key exchange packet for another
				// algorithm. The negotiated result is none, so drop it.
				if _, err := s.nextPacket(); err != nil {
					return err
				}
			}
			return nil
		default:
			return fmt.Errorf("unexpected message %d during handshake", payload[0])
		}
	}
}

func (s *Session) nextPacket() ([]byte, error) {
	payload, err := readPacket(s.reader)
	if err != nil {
		return nil, err
	}
	s.inSeq++
	return payload, nil
}

func readIdent(r *bufio.Reader) (string, error) {
	// RFC 4253 section 4.2: a server may send other lines before its version line.
	for range maxBannerLines {
		line, err := readLine(r)
		if err != nil {
			return "", err
		}
		if !strings.HasPrefix(line, "SSH-") {
			continue
		}
		if !strings.HasPrefix(line, "SSH-2.0-") && !strings.HasPrefix(line, "SSH-1.99-") {
			return "", fmt.Errorf("unsupported protocol version: %q", line)
		}
		return line, nil
	}
	return "", errors.New("no SSH version line received")
}

func readLine(r *bufio.Reader) (string, error) {
	var line []byte
	for {
		b, err := r.ReadByte()
		if err != nil {
			return "", err
		}
		if b == '\n' {
			return strings.TrimSuffix(string(line), "\r"), nil
		}
		if len(line) >= maxIdentLineLength {
			return "", errors.New("version line too long")
		}
		line = append(line, b)
	}
}

func buildKexInit() ([]byte, error) {
	b := newBuilder(msgKexInit)
	cookie := make([]byte, 16)
	if _, err := rand.Read(cookie); err != nil {
		return nil, err
	}
	b.raw(cookie)
	// In order: key exchange, host key, encryption (both directions), MAC (both
	// directions), compression (both directions).
	for range 8 {
		b.str(algoNone)
	}
	// Language lists for both directions, left empty.
	b.str("").str("")
	b.bool(false) // first_kex_packet_follows
	b.uint32(0)   // reserved
	return b.bytes(), nil
}

// checkKexInit verifies that the peer also accepts the "none" key exchange. It reports
// whether a guessed key exchange packet follows and must be discarded.
func checkKexInit(payload []byte) (guessFollows bool, err error) {
	p := parser{buf: payload[1:]}
	p.take(16) // cookie
	kex := strings.Split(p.str(), ",")
	for range 9 {
		p.strBytes()
	}
	firstFollows := p.bool()
	p.uint32()
	if p.err != nil {
		return false, fmt.Errorf("KEXINIT: %w", p.err)
	}
	if !slices.Contains(kex, algoNone) {
		return false, fmt.Errorf("peer does not accept an unencrypted session; its key exchange algorithms: %v", kex)
	}
	return firstFollows && kex[0] != algoNone, nil
}

func parseDisconnect(payload []byte) error {
	p := parser{buf: payload[1:]}
	reason := p.uint32()
	description := p.str()
	if p.err != nil {
		return errors.New("peer disconnected")
	}
	return fmt.Errorf("peer disconnected (reason %d): %s", reason, description)
}

// PeerIdent returns the peer's version line, e.g. "SSH-2.0-dev-tunnels-ssh_3.12.42".
func (s *Session) PeerIdent() string {
	return s.peerIdent
}

// Done is closed when the session ends.
func (s *Session) Done() <-chan struct{} {
	return s.done
}

// Err returns why the session ended, or nil while it is still alive.
func (s *Session) Err() error {
	select {
	case <-s.done:
		return s.err
	default:
		return nil
	}
}

// Close shuts down the session and the underlying connection, failing all channels.
func (s *Session) Close() error {
	s.fail(ErrSessionClosed)
	return nil
}

func (s *Session) fail(err error) {
	s.closeOnce.Do(func() {
		s.err = err
		close(s.done)
		s.conn.Close()

		s.ctlMu.Lock()
		s.ctlClosed = true
		s.ctlQueue = nil
		s.ctlCond.Broadcast()
		s.ctlMu.Unlock()

		s.mu.Lock()
		channels := s.channels
		s.channels = nil
		s.mu.Unlock()
		for _, ch := range channels {
			ch.abort()
		}

		s.reqMu.Lock()
		for _, reply := range s.replies {
			close(reply)
		}
		s.replies = nil
		s.reqMu.Unlock()
	})
}

// send writes one packet synchronously. It is called from caller goroutines.
func (s *Session) send(parts ...[]byte) error {
	s.writeMu.Lock()
	select {
	case <-s.done:
		s.writeMu.Unlock()
		return s.err
	default:
	}
	err := writePacket(s.conn, parts...)
	s.writeMu.Unlock()
	if err != nil {
		s.fail(fmt.Errorf("plainssh: write failed: %w", err))
		return s.Err()
	}
	return nil
}

// sendAsync is called from the read loop. The read loop must never block on a write:
// if both sides' read loops wait for the other to drain data, neither can read.
// So every reply it produces is queued and written by controlLoop.
func (s *Session) sendAsync(payload []byte) {
	s.ctlMu.Lock()
	if s.ctlClosed {
		s.ctlMu.Unlock()
		return
	}
	if len(s.ctlQueue) >= maxControlQueue {
		s.ctlMu.Unlock()
		s.fail(errors.New("plainssh: too many queued control messages"))
		return
	}
	s.ctlQueue = append(s.ctlQueue, payload)
	s.ctlCond.Signal()
	s.ctlMu.Unlock()
}

func (s *Session) controlLoop() {
	for {
		s.ctlMu.Lock()
		for len(s.ctlQueue) == 0 && !s.ctlClosed {
			s.ctlCond.Wait()
		}
		if s.ctlClosed {
			s.ctlMu.Unlock()
			return
		}
		batch := s.ctlQueue
		s.ctlQueue = nil
		s.ctlMu.Unlock()

		for _, payload := range batch {
			if s.send(payload) != nil {
				return
			}
		}
	}
}

func (s *Session) readLoop() {
	for {
		payload, err := s.nextPacket()
		if err != nil {
			s.fail(fmt.Errorf("plainssh: connection lost: %w", err))
			return
		}
		if err := s.dispatch(payload); err != nil {
			s.fail(fmt.Errorf("plainssh: %w", err))
			return
		}
	}
}

func (s *Session) dispatch(payload []byte) error {
	p := parser{buf: payload[1:]}
	switch payload[0] {
	case msgIgnore, msgDebug, msgUnimplemented, msgExtInfo, msgNewKeys,
		msgServiceAccept, msgUserauthSuccess, msgChannelSuccess, msgChannelFailure:
		// Meaningless for an unencrypted session, or replies we do not care about.
		return nil

	case msgDisconnect:
		return parseDisconnect(payload)

	case msgKexInit:
		// The peer started a re-key. The outcome can only be none again, so replying
		// with a KEXINIT is enough.
		if _, err := checkKexInit(payload); err != nil {
			return err
		}
		kexInit, err := buildKexInit()
		if err != nil {
			return err
		}
		s.sendAsync(kexInit)
		return nil

	case msgServiceRequest:
		// Microsoft's implementation skips these two after negotiating none, but some
		// client libraries still run the authentication flow. Let it through.
		name := p.str()
		if p.err != nil {
			return p.err
		}
		if s.cfg.Role == RoleServer {
			s.sendAsync(newBuilder(msgServiceAccept).str(name).bytes())
		}
		return nil

	case msgUserauthRequest:
		if s.cfg.Role == RoleServer {
			s.sendAsync([]byte{msgUserauthSuccess})
		}
		return nil

	case msgGlobalRequest:
		return s.handleGlobalRequest(&p)

	case msgRequestSuccess, msgRequestFailure:
		return s.handleRequestReply(payload[0] == msgRequestSuccess, p.rest())

	case msgChannelOpen:
		return s.handleChannelOpen(&p)

	case msgChannelOpenConfirmation:
		id, remoteID, window, maxPacket := p.uint32(), p.uint32(), p.uint32(), p.uint32()
		if p.err != nil {
			return p.err
		}
		ch := s.lookup(id)
		if ch == nil {
			return fmt.Errorf("open confirmation for unknown channel %d", id)
		}
		return ch.handleOpenConfirmation(remoteID, window, maxPacket)

	case msgChannelOpenFailure:
		id, reason, message := p.uint32(), p.uint32(), p.str()
		if p.err != nil {
			return p.err
		}
		ch := s.lookup(id)
		if ch == nil {
			return fmt.Errorf("open failure for unknown channel %d", id)
		}
		s.remove(id)
		return ch.handleOpenFailure(&OpenChannelError{Reason: RejectionReason(reason), Message: message})

	case msgChannelWindowAdjust:
		id, delta := p.uint32(), p.uint32()
		if p.err != nil {
			return p.err
		}
		if ch := s.lookup(id); ch != nil {
			return ch.handleWindowAdjust(delta)
		}
		return nil

	case msgChannelData:
		id, data := p.uint32(), p.strBytes()
		if p.err != nil {
			return p.err
		}
		if ch := s.lookup(id); ch != nil {
			return ch.handleData(data, false)
		}
		return nil

	case msgChannelExtendedData:
		id := p.uint32()
		p.uint32() // data type code, e.g. stderr
		data := p.strBytes()
		if p.err != nil {
			return p.err
		}
		if ch := s.lookup(id); ch != nil {
			return ch.handleData(data, true)
		}
		return nil

	case msgChannelEOF:
		id := p.uint32()
		if p.err != nil {
			return p.err
		}
		if ch := s.lookup(id); ch != nil {
			ch.handleEOF()
		}
		return nil

	case msgChannelClose:
		id := p.uint32()
		if p.err != nil {
			return p.err
		}
		if ch := s.lookup(id); ch != nil {
			ch.handleClose()
		}
		return nil

	case msgChannelRequest:
		id := p.uint32()
		p.strBytes() // request type
		wantReply := p.bool()
		if p.err != nil {
			return p.err
		}
		// Channels are plain byte streams at this layer; no channel request is supported.
		if ch := s.lookup(id); ch != nil && wantReply {
			if remoteID, ok := ch.remote(); ok {
				s.sendAsync(newBuilder(msgChannelFailure).uint32(remoteID).bytes())
			}
		}
		return nil

	default:
		// inSeq was incremented after reading this packet, so the packet's own sequence
		// number is inSeq-1.
		s.sendAsync(newBuilder(msgUnimplemented).uint32(s.inSeq - 1).bytes())
		return nil
	}
}

func (s *Session) handleGlobalRequest(p *parser) error {
	name := p.str()
	wantReply := p.bool()
	payload := p.rest()
	if p.err != nil {
		return p.err
	}
	var ok bool
	var reply []byte
	if s.cfg.GlobalRequest != nil {
		ok, reply = s.cfg.GlobalRequest(name, payload)
	}
	if !wantReply {
		return nil
	}
	if ok {
		s.sendAsync(newBuilder(msgRequestSuccess).raw(reply).bytes())
	} else {
		s.sendAsync([]byte{msgRequestFailure})
	}
	return nil
}

func (s *Session) handleRequestReply(ok bool, payload []byte) error {
	s.reqMu.Lock()
	if len(s.replies) == 0 {
		s.reqMu.Unlock()
		return errors.New("global request reply without a pending request")
	}
	reply := s.replies[0]
	s.replies = s.replies[1:]
	s.reqMu.Unlock()
	reply <- requestReply{ok: ok, payload: payload}
	return nil
}

// SendRequest sends a global request and, if wantReply is true, waits for the reply.
func (s *Session) SendRequest(ctx context.Context, name string, wantReply bool, payload []byte) (ok bool, reply []byte, err error) {
	msg := newBuilder(msgGlobalRequest).str(name).bool(wantReply).raw(payload).bytes()
	if !wantReply {
		return false, nil, s.send(msg)
	}

	wait := make(chan requestReply, 1)
	s.reqMu.Lock()
	select {
	case <-s.done:
		s.reqMu.Unlock()
		return false, nil, s.err
	default:
	}
	s.replies = append(s.replies, wait)
	err = s.send(msg)
	s.reqMu.Unlock()
	if err != nil {
		return false, nil, err
	}

	select {
	case r, open := <-wait:
		if !open {
			return false, nil, s.Err()
		}
		return r.ok, r.payload, nil
	case <-ctx.Done():
		// The reply still arrives in order and lands in the buffered wait channel, so
		// later requests keep matching their replies.
		return false, nil, ctx.Err()
	}
}

func (s *Session) lookup(id uint32) *Channel {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.channels[id]
}

func (s *Session) remove(id uint32) {
	s.mu.Lock()
	delete(s.channels, id)
	s.mu.Unlock()
}

// register assigns a local id to the channel and records it. It returns the session
// error if the session has already ended.
func (s *Session) register(ch *Channel) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.channels == nil {
		return s.err
	}
	ch.localID = s.nextID
	s.nextID++
	s.channels[ch.localID] = ch
	return nil
}
