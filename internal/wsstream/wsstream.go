// Package wsstream adapts a WebSocket connection to a plain byte stream.
//
// The Dev Tunnels relay protocol runs SSH over WebSocket binary messages. Message
// boundaries carry no meaning, so both the relay and the agent treat the connection as
// an io.ReadWriteCloser.
package wsstream

import (
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

const (
	// DefaultPingInterval is how often a keepalive ping is sent.
	DefaultPingInterval = 30 * time.Second
	// maxMessageSize bounds a single inbound message. Peers send one SSH packet per
	// message and those are capped at 1 MiB, so this leaves generous headroom.
	maxMessageSize = 4 << 20
	controlTimeout = 10 * time.Second
)

// Stream is a byte stream over WebSocket binary messages.
//
// Read must be called from a single goroutine at a time, as must Write; one reader and
// one writer may run concurrently.
type Stream struct {
	conn         *websocket.Conn
	pingInterval time.Duration
	idleTimeout  time.Duration

	writeMu sync.Mutex
	reader  io.Reader // the inbound message currently being consumed

	closeOnce sync.Once
	closed    chan struct{}
}

// New wraps conn. A positive pingInterval enables keepalive: a ping is sent at that
// interval and a Read that sees no traffic at all, pongs included, for more than twice
// the interval fails. Zero or a negative value disables keepalive.
func New(conn *websocket.Conn, pingInterval time.Duration) *Stream {
	s := &Stream{conn: conn, pingInterval: pingInterval, closed: make(chan struct{})}
	conn.SetReadLimit(maxMessageSize)
	if pingInterval > 0 {
		s.idleTimeout = 2*pingInterval + pingInterval/2
		conn.SetPongHandler(func(string) error {
			return conn.SetReadDeadline(time.Now().Add(s.idleTimeout))
		})
		go s.pingLoop()
	}
	return s
}

func (s *Stream) pingLoop() {
	ticker := time.NewTicker(s.pingInterval)
	defer ticker.Stop()
	for {
		select {
		case <-s.closed:
			return
		case <-ticker.C:
			// WriteControl may run concurrently with message writes.
			if err := s.conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(controlTimeout)); err != nil {
				return
			}
		}
	}
}

// Read returns bytes from the inbound binary messages. A clean close by the peer is
// reported as io.EOF.
func (s *Stream) Read(p []byte) (int, error) {
	for {
		if s.reader == nil {
			if s.idleTimeout > 0 {
				// The deadline counts from the moment we start waiting for traffic. A
				// caller that was busy elsewhere, for example blocked on flow control,
				// must not find the connection already timed out when it comes back.
				if err := s.conn.SetReadDeadline(time.Now().Add(s.idleTimeout)); err != nil {
					return 0, err
				}
			}
			messageType, reader, err := s.conn.NextReader()
			if err != nil {
				if websocket.IsCloseError(err, websocket.CloseNormalClosure, websocket.CloseGoingAway) {
					return 0, io.EOF
				}
				return 0, err
			}
			if messageType != websocket.BinaryMessage {
				return 0, fmt.Errorf("wsstream: unexpected message type %d", messageType)
			}
			s.reader = reader
		}
		n, err := s.reader.Read(p)
		if err == io.EOF {
			// End of this message, not of the stream.
			s.reader = nil
			if n > 0 {
				return n, nil
			}
			continue
		}
		return n, err
	}
}

// Write sends p as one binary message.
func (s *Stream) Write(p []byte) (int, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if err := s.conn.WriteMessage(websocket.BinaryMessage, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Close closes the connection without a closing handshake.
func (s *Stream) Close() error {
	return s.close(nil)
}

// CloseWithStatus sends a close frame with the given status code and reason, then
// closes the connection. The reason is truncated to fit a control frame.
func (s *Stream) CloseWithStatus(code int, reason string) error {
	const maxReason = 123 // a control frame payload is at most 125 bytes, 2 of them the code
	if len(reason) > maxReason {
		reason = reason[:maxReason]
	}
	return s.close(websocket.FormatCloseMessage(code, reason))
}

func (s *Stream) close(closeMessage []byte) error {
	// Closing twice is harmless: every owner of the stream may close it on its way out.
	var err error
	s.closeOnce.Do(func() {
		close(s.closed)
		if closeMessage != nil {
			_ = s.conn.WriteControl(websocket.CloseMessage, closeMessage, time.Now().Add(controlTimeout))
		}
		err = s.conn.Close()
	})
	return err
}
