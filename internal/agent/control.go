package agent

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"sync"
	"time"

	"github.com/remote-tunnel/remote-tunnel/internal/controlproto"
)

const (
	// Size of the chunks read from a server socket, matching the CLI's bridge.
	bridgeBufferSize = 64 * 1024
	bridgeDialTime   = 5 * time.Second
	serverLogInfo    = 2
	// installTimeout bounds downloading, unpacking and starting a server.
	installTimeout = 30 * time.Minute
)

// controlSession serves the VS Code CLI control protocol on one client connection to
// the tunnel's control port. A client uses it to have a VS Code Server started and then
// to carry that server's connections, each identified by a socket id.
type controlSession struct {
	log      *slog.Logger
	launcher ServerLauncher
	tunnelID string
	conn     *controlproto.Conn

	mu      sync.Mutex
	bridges map[uint16]net.Conn
	closed  bool
}

// serveControl runs a control session on stream until the client disconnects.
func serveControl(log *slog.Logger, launcher ServerLauncher, tunnelID string, stream io.ReadWriteCloser) {
	s := &controlSession{
		log:      log,
		launcher: launcher,
		tunnelID: tunnelID,
		conn:     controlproto.NewConn(stream),
		bridges:  make(map[uint16]net.Conn),
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer func() {
		cancel()
		stream.Close()
		s.closeBridges()
	}()

	// The host speaks first, announcing what it supports.
	if err := s.conn.Notify(controlproto.MethodVersion, versionInfo()); err != nil {
		return
	}
	for {
		message, err := s.conn.Read()
		if err != nil {
			if err != io.EOF {
				s.log.Debug("control connection ended", "err", err)
			}
			return
		}
		if message.Method == "" {
			// A response to something we sent. The host makes no requests that need one.
			continue
		}
		s.dispatch(ctx, message)
	}
}

func versionInfo() controlproto.VersionInfo {
	return controlproto.VersionInfo{Version: ident, ProtocolVersion: controlproto.ProtocolVersion}
}

// dispatch handles one request or notification. Everything except "serve" is answered
// inline, which keeps the bytes of each socket in the order they were sent.
func (s *controlSession) dispatch(ctx context.Context, message *controlproto.Message) {
	switch message.Method {
	case controlproto.MethodPing:
		s.reply(message, controlproto.Empty{}, nil)
	case controlproto.MethodVersion:
		s.reply(message, versionInfo(), nil)
	case controlproto.MethodGetHostname:
		hostname, err := os.Hostname()
		s.reply(message, controlproto.HostnameResult{Value: hostname}, err)
	case controlproto.MethodServerMsg:
		var params controlproto.ServerMessage
		if err := controlproto.Unmarshal(message.Params, &params); err != nil {
			s.reply(message, nil, fmt.Errorf("invalid servermsg params: %w", err))
			return
		}
		s.reply(message, controlproto.Empty{}, s.writeToServer(params))
	case controlproto.MethodServe:
		var params controlproto.ServeParams
		if err := controlproto.Unmarshal(message.Params, &params); err != nil {
			s.reply(message, nil, fmt.Errorf("invalid serve params: %w", err))
			return
		}
		// Installing and starting a server can take a while. Doing it off the read loop
		// keeps the sockets that are already attached flowing meanwhile.
		go func() { s.reply(message, controlproto.Empty{}, s.serve(ctx, params)) }()
	default:
		s.reply(message, nil, fmt.Errorf("Method not found: %s", message.Method))
	}
}

// reply answers a request. Notifications carry no id and get no answer.
func (s *controlSession) reply(message *controlproto.Message, result any, err error) {
	if err != nil {
		s.log.Debug("control request failed", "method", message.Method, "err", err)
	}
	if message.ID == nil {
		return
	}
	if err != nil {
		_ = s.conn.ReplyError(*message.ID, err.Error())
		return
	}
	_ = s.conn.Reply(*message.ID, result)
}

// serve makes the requested server available and attaches it to the socket id.
func (s *controlSession) serve(ctx context.Context, params controlproto.ServeParams) error {
	if params.Compress {
		return fmt.Errorf("compressed server messages are not supported by this host")
	}
	if params.CommitID == nil || *params.CommitID == "" {
		return fmt.Errorf("serve requires a commit_id")
	}
	token := controlproto.ConnectionToken(s.tunnelID)
	if params.ConnectionToken != nil && *params.ConnectionToken != "" {
		token = *params.ConnectionToken
	}
	// The installation must not end with the connection that asked for it: a client
	// that gives up and retries then waits for the same download instead of restarting
	// it, which on a slow link would never finish.
	installCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), installTimeout)
	defer cancel()
	socketPath, err := s.launcher.Ensure(installCtx, ServerRequest{
		Commit:          *params.CommitID,
		Quality:         params.Quality,
		Version:         params.Version,
		Release:         params.Release,
		ServerApp:       params.ServerApp,
		IDEVersion:      params.IDEVersion,
		ConnectionToken: token,
		Log: func(line string) {
			_ = s.conn.Notify(controlproto.MethodServerLog, controlproto.ServerLog{Line: line, Level: serverLogInfo})
		},
	})
	if err != nil {
		return err
	}
	server, err := net.DialTimeout("unix", socketPath, bridgeDialTime)
	if err != nil {
		return fmt.Errorf("connecting to the server: %w", err)
	}

	s.mu.Lock()
	if _, taken := s.bridges[params.SocketID]; taken || s.closed {
		closed := s.closed
		s.mu.Unlock()
		server.Close()
		if closed {
			return context.Canceled
		}
		return fmt.Errorf("socket id %d is already in use", params.SocketID)
	}
	s.bridges[params.SocketID] = server
	s.mu.Unlock()

	go s.pumpFromServer(params.SocketID, server)
	return nil
}

// pumpFromServer forwards what the server sends to the client until the server closes.
func (s *controlSession) pumpFromServer(socketID uint16, server net.Conn) {
	buf := make([]byte, bridgeBufferSize)
	for {
		n, err := server.Read(buf)
		if n > 0 {
			message := controlproto.ServerMessage{SocketID: socketID, Body: buf[:n]}
			if s.conn.Notify(controlproto.MethodServerMsg, message) != nil {
				break
			}
		}
		if err != nil {
			break
		}
	}
	server.Close()
	s.mu.Lock()
	// Only announce the close if this bridge is still the one attached to the id.
	stillAttached := s.bridges[socketID] == server
	if stillAttached {
		delete(s.bridges, socketID)
	}
	s.mu.Unlock()
	if stillAttached {
		_ = s.conn.Notify(controlproto.MethodServerClose, controlproto.ServerClosed{SocketID: socketID})
	}
}

func (s *controlSession) writeToServer(message controlproto.ServerMessage) error {
	s.mu.Lock()
	server := s.bridges[message.SocketID]
	s.mu.Unlock()
	if server == nil {
		return fmt.Errorf("no server is attached to socket id %d", message.SocketID)
	}
	_, err := server.Write(message.Body)
	return err
}

func (s *controlSession) closeBridges() {
	s.mu.Lock()
	bridges := s.bridges
	s.bridges = make(map[uint16]net.Conn)
	s.closed = true
	s.mu.Unlock()
	for _, server := range bridges {
		server.Close()
	}
}
