package plainssh

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"sync"
	"sync/atomic"
)

const (
	// Receive window and per-packet data limit, matching Microsoft's defaults
	// (1 MiB / 32 KiB).
	defaultWindow    = 1 << 20
	defaultMaxPacket = 32 * 1024
)

// RejectionReason is the reason code for refusing a channel open (RFC 4254 section 5.1).
type RejectionReason uint32

const (
	Prohibited         RejectionReason = 1
	ConnectionFailed   RejectionReason = 2
	UnknownChannelType RejectionReason = 3
	ResourceShortage   RejectionReason = 4
)

// OpenChannelError is returned by OpenChannel when the peer refuses the channel.
type OpenChannelError struct {
	Reason  RejectionReason
	Message string
}

func (e *OpenChannelError) Error() string {
	return fmt.Sprintf("plainssh: peer refused the channel (reason %d): %s", e.Reason, e.Message)
}

// NewChannel is a peer-initiated channel awaiting a decision. Exactly one of Accept or
// Reject must be called.
type NewChannel struct {
	s         *Session
	chanType  string
	extra     []byte
	remoteID  uint32
	window    uint32
	maxPacket uint32
	decided   atomic.Bool
}

// Type returns the channel type, e.g. "client-ssh-session-stream".
func (nc *NewChannel) Type() string {
	return nc.chanType
}

// ExtraData returns the type-specific data carried by the open request.
func (nc *NewChannel) ExtraData() []byte {
	return nc.extra
}

var errAlreadyDecided = errors.New("plainssh: channel already accepted or rejected")

// Accept accepts the channel.
func (nc *NewChannel) Accept() (*Channel, error) {
	if !nc.decided.CompareAndSwap(false, true) {
		return nil, errAlreadyDecided
	}
	if nc.maxPacket == 0 {
		err := errors.New("plainssh: peer announced a zero maximum packet size")
		_ = nc.s.send(openFailure(nc.remoteID, ConnectionFailed, "max packet size is zero"))
		return nil, err
	}
	ch := newChannel(nc.s, nc.chanType)
	ch.opened = true
	ch.remoteID = nc.remoteID
	ch.remoteWindow = nc.window
	ch.remoteMaxPacket = nc.maxPacket
	if err := nc.s.register(ch); err != nil {
		return nil, err
	}
	confirm := newBuilder(msgChannelOpenConfirmation).
		uint32(ch.remoteID).uint32(ch.localID).
		uint32(defaultWindow).uint32(defaultMaxPacket).bytes()
	if err := nc.s.send(confirm); err != nil {
		return nil, err
	}
	return ch, nil
}

// Reject refuses the channel.
func (nc *NewChannel) Reject(reason RejectionReason, message string) error {
	if !nc.decided.CompareAndSwap(false, true) {
		return errAlreadyDecided
	}
	return nc.s.send(openFailure(nc.remoteID, reason, message))
}

func openFailure(remoteID uint32, reason RejectionReason, message string) []byte {
	return newBuilder(msgChannelOpenFailure).
		uint32(remoteID).uint32(uint32(reason)).str(message).str("").bytes()
}

func (s *Session) handleChannelOpen(p *parser) error {
	nc := &NewChannel{s: s}
	nc.chanType = p.str()
	nc.remoteID = p.uint32()
	nc.window = p.uint32()
	nc.maxPacket = p.uint32()
	nc.extra = p.rest()
	if p.err != nil {
		return p.err
	}
	select {
	case s.incoming <- nc:
	default:
		s.sendAsync(openFailure(nc.remoteID, ResourceShortage, "too many pending channels"))
	}
	return nil
}

// Accept waits for the next channel opened by the peer.
// If it is never called, peer-initiated channels stay pending and are rejected
// automatically once the backlog is full.
func (s *Session) Accept(ctx context.Context) (*NewChannel, error) {
	select {
	case nc := <-s.incoming:
		return nc, nil
	case <-s.done:
		return nil, s.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// OpenChannel opens a channel to the peer and returns once the peer confirms it.
func (s *Session) OpenChannel(ctx context.Context, chanType string, extra []byte) (*Channel, error) {
	ch := newChannel(s, chanType)
	ch.openResult = make(chan error, 1)
	if err := s.register(ch); err != nil {
		return nil, err
	}
	open := newBuilder(msgChannelOpen).
		str(chanType).uint32(ch.localID).
		uint32(defaultWindow).uint32(defaultMaxPacket).raw(extra).bytes()
	if err := s.send(open); err != nil {
		return nil, err
	}
	select {
	case err := <-ch.openResult:
		if err != nil {
			return nil, err
		}
		return ch, nil
	case <-ctx.Done():
		ch.abandon()
		return nil, ctx.Err()
	}
}

// Channel is a bidirectional byte stream with SSH window flow control. It implements
// io.ReadWriteCloser.
type Channel struct {
	s          *Session
	chanType   string
	localID    uint32
	openResult chan error // set only for locally opened channels

	sendMu sync.Mutex // keeps the chunks of one Write contiguous

	mu        sync.Mutex
	readCond  *sync.Cond
	writeCond *sync.Cond

	opened    bool
	abandoned bool // the OpenChannel caller gave up waiting

	remoteID        uint32
	remoteWindow    uint32 // bytes we may still send
	remoteMaxPacket uint32
	localWindow     uint32 // bytes the peer may still send
	unacked         uint32 // bytes consumed by the reader, not yet returned via WINDOW_ADJUST
	buf             bytes.Buffer

	recvEOF   bool
	sentEOF   bool
	recvClose bool
	sentClose bool
	dead      bool // the session has failed
}

func newChannel(s *Session, chanType string) *Channel {
	ch := &Channel{s: s, chanType: chanType, localWindow: defaultWindow}
	ch.readCond = sync.NewCond(&ch.mu)
	ch.writeCond = sync.NewCond(&ch.mu)
	return ch
}

// Type returns the channel type.
func (ch *Channel) Type() string {
	return ch.chanType
}

func (ch *Channel) remote() (uint32, bool) {
	ch.mu.Lock()
	defer ch.mu.Unlock()
	return ch.remoteID, ch.opened
}

func (ch *Channel) handleOpenConfirmation(remoteID, window, maxPacket uint32) error {
	ch.mu.Lock()
	if ch.opened || ch.openResult == nil {
		ch.mu.Unlock()
		return fmt.Errorf("unexpected open confirmation for channel %d", ch.localID)
	}
	if maxPacket == 0 {
		ch.mu.Unlock()
		return fmt.Errorf("peer announced a zero maximum packet size for channel %d", ch.localID)
	}
	ch.opened = true
	ch.remoteID = remoteID
	ch.remoteWindow = window
	ch.remoteMaxPacket = maxPacket
	abandoned := ch.abandoned
	if abandoned {
		ch.sentClose = true
	}
	ch.mu.Unlock()

	if abandoned {
		ch.s.sendAsync(newBuilder(msgChannelClose).uint32(remoteID).bytes())
		return nil
	}
	ch.openResult <- nil
	return nil
}

func (ch *Channel) handleOpenFailure(openErr error) error {
	ch.mu.Lock()
	invalid := ch.opened || ch.openResult == nil
	ch.mu.Unlock()
	if invalid {
		return fmt.Errorf("unexpected open failure for channel %d", ch.localID)
	}
	select {
	case ch.openResult <- openErr:
	default:
	}
	return nil
}

// abandon is called when the OpenChannel ctx is cancelled. If the confirmation has
// already arrived the channel is closed right away;
// otherwise it is flagged so the read loop closes it when the confirmation arrives.
func (ch *Channel) abandon() {
	ch.mu.Lock()
	if !ch.opened {
		ch.abandoned = true
		ch.mu.Unlock()
		return
	}
	ch.mu.Unlock()
	ch.Close()
}

// abort is called when the session fails and wakes every caller blocked on the channel.
func (ch *Channel) abort() {
	ch.mu.Lock()
	ch.dead = true
	ch.readCond.Broadcast()
	ch.writeCond.Broadcast()
	ch.mu.Unlock()
	if ch.openResult != nil {
		select {
		case ch.openResult <- ch.s.err:
		default:
		}
	}
}

func (ch *Channel) handleWindowAdjust(delta uint32) error {
	ch.mu.Lock()
	defer ch.mu.Unlock()
	if uint64(ch.remoteWindow)+uint64(delta) > math.MaxUint32 {
		return fmt.Errorf("window adjustment overflow on channel %d", ch.localID)
	}
	ch.remoteWindow += delta
	ch.writeCond.Broadcast()
	return nil
}

func (ch *Channel) handleData(data []byte, extended bool) error {
	size := uint32(len(data))
	ch.mu.Lock()
	if size > ch.localWindow {
		ch.mu.Unlock()
		return fmt.Errorf("peer exceeded the flow control window on channel %d", ch.localID)
	}
	ch.localWindow -= size
	if ch.sentClose || ch.recvEOF {
		// Closed locally, or the peer keeps sending after its EOF: drop the data.
		ch.mu.Unlock()
		return nil
	}
	if extended {
		// Extended data (e.g. stderr) is unused here: drop it and return the window at once.
		ch.localWindow += size
		remoteID := ch.remoteID
		ch.mu.Unlock()
		if size > 0 {
			ch.s.sendAsync(newBuilder(msgChannelWindowAdjust).uint32(remoteID).uint32(size).bytes())
		}
		return nil
	}
	ch.buf.Write(data)
	ch.readCond.Broadcast()
	ch.mu.Unlock()
	return nil
}

func (ch *Channel) handleEOF() {
	ch.mu.Lock()
	ch.recvEOF = true
	ch.readCond.Broadcast()
	ch.mu.Unlock()
}

func (ch *Channel) handleClose() {
	ch.mu.Lock()
	ch.recvClose = true
	needReply := ch.opened && !ch.sentClose
	if needReply {
		ch.sentClose = true
	}
	remoteID := ch.remoteID
	ch.readCond.Broadcast()
	ch.writeCond.Broadcast()
	ch.mu.Unlock()

	if needReply {
		ch.s.sendAsync(newBuilder(msgChannelClose).uint32(remoteID).bytes())
	}
	ch.s.remove(ch.localID)
}

// Read reads data sent by the peer. After the peer's EOF or a close, it drains the
// buffered data and then returns io.EOF.
func (ch *Channel) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	ch.mu.Lock()
	for ch.buf.Len() == 0 && !ch.recvEOF && !ch.recvClose && !ch.sentClose && !ch.dead {
		ch.readCond.Wait()
	}
	if ch.buf.Len() == 0 {
		ended := ch.recvEOF || ch.recvClose || ch.sentClose
		ch.mu.Unlock()
		if !ended {
			return 0, ch.s.Err()
		}
		return 0, io.EOF
	}

	n, _ := ch.buf.Read(p)
	ch.unacked += uint32(n)
	var adjust uint32
	if ch.unacked >= defaultWindow/2 && !ch.recvEOF && !ch.recvClose && !ch.sentClose && !ch.dead {
		adjust = ch.unacked
		ch.unacked = 0
		ch.localWindow += adjust
	}
	remoteID := ch.remoteID
	ch.mu.Unlock()

	if adjust > 0 {
		// The data was read successfully. Failing to return the window only affects later
		// reads, so the error is left for the next call to report.
		_ = ch.s.send(newBuilder(msgChannelWindowAdjust).uint32(remoteID).uint32(adjust).bytes())
	}
	return n, nil
}

func (ch *Channel) writable() bool {
	return !ch.sentEOF && !ch.sentClose && !ch.recvClose && !ch.dead
}

// Write sends data, blocking while the peer's window is exhausted.
func (ch *Channel) Write(p []byte) (int, error) {
	ch.sendMu.Lock()
	defer ch.sendMu.Unlock()

	total := 0
	for len(p) > 0 {
		ch.mu.Lock()
		for ch.remoteWindow == 0 && ch.writable() {
			ch.writeCond.Wait()
		}
		if !ch.writable() {
			dead := ch.dead
			ch.mu.Unlock()
			if dead {
				return total, ch.s.Err()
			}
			return total, io.ErrClosedPipe
		}
		size := min(ch.remoteWindow, ch.remoteMaxPacket, defaultMaxPacket)
		if uint64(len(p)) < uint64(size) {
			size = uint32(len(p))
		}
		ch.remoteWindow -= size
		remoteID := ch.remoteID
		ch.mu.Unlock()

		head := newBuilder(msgChannelData).uint32(remoteID).uint32(size).bytes()
		if err := ch.s.send(head, p[:size]); err != nil {
			return total, err
		}
		total += int(size)
		p = p[size:]
	}
	return total, nil
}

// CloseWrite signals EOF to the peer. Reading remains possible afterwards.
func (ch *Channel) CloseWrite() error {
	ch.mu.Lock()
	if !ch.writable() {
		ch.mu.Unlock()
		return nil
	}
	ch.sentEOF = true
	remoteID := ch.remoteID
	ch.writeCond.Broadcast()
	ch.mu.Unlock()

	// Wait for an in-flight Write to finish its current chunk so EOF follows the data.
	ch.sendMu.Lock()
	defer ch.sendMu.Unlock()
	return ch.s.send(newBuilder(msgChannelEOF).uint32(remoteID).bytes())
}

// Close closes the channel. Data not yet read can still be read afterwards.
func (ch *Channel) Close() error {
	ch.mu.Lock()
	if ch.sentClose || ch.dead || !ch.opened {
		ch.mu.Unlock()
		return nil
	}
	ch.sentClose = true
	remoteID := ch.remoteID
	ch.readCond.Broadcast()
	ch.writeCond.Broadcast()
	ch.mu.Unlock()

	// The channel is removed from the session only when the peer's CLOSE arrives; see
	// handleClose.
	ch.sendMu.Lock()
	defer ch.sendMu.Unlock()
	return ch.s.send(newBuilder(msgChannelClose).uint32(remoteID).bytes())
}
