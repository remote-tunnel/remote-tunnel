// Package controlproto implements the wire format of the VS Code CLI control protocol:
// the msgpack RPC that a tunnel client speaks to the host on the tunnel's control port
// to have a VS Code Server started and to exchange its traffic.
//
// It mirrors cli/src/tunnels/protocol.rs and cli/src/rpc.rs in microsoft/vscode.
// Messages are msgpack maps written back to back with no length prefix (protocol
// version 4 and later). A message is one of:
//
//	request:      {id, method, params}
//	notification: {id: nil, method, params}
//	success:      {id, result}
//	failure:      {id, error: {code, message}}
package controlproto

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"sync"

	"github.com/vmihailenco/msgpack/v5"
)

const (
	// Port is the tunnel port on which a host serves the control protocol.
	Port = 31545

	// ProtocolVersion is the protocol version this implementation announces. Version 4
	// is the last one that only concerns the control connection itself: 2 added
	// compression of server messages (not implemented here; such requests are refused),
	// 3 derives the server's connection token from the tunnel id, and 4 dropped the
	// length prefix. Versions 5 and 6 add agent host endpoints.
	ProtocolVersion = 4

	MethodVersion     = "version"
	MethodPing        = "ping"
	MethodGetHostname = "gethostname"
	MethodServe       = "serve"
	MethodServerMsg   = "servermsg"
	MethodServerClose = "serverclose"
	MethodServerLog   = "serverlog"

	// ErrorCodeFailure is the code the CLI uses for a failed or unknown method.
	ErrorCodeFailure = -1
)

// Message is any message on a control connection. Which fields are set tells requests,
// notifications and responses apart.
type Message struct {
	// ID is nil for a notification. It is always encoded, as the CLI does.
	ID     *uint32            `msgpack:"id"`
	Method string             `msgpack:"method,omitempty"`
	Params msgpack.RawMessage `msgpack:"params,omitempty"`
	Result msgpack.RawMessage `msgpack:"result,omitempty"`
	Error  *ResponseError     `msgpack:"error,omitempty"`
}

// ResponseError is the error of a failed request.
type ResponseError struct {
	Code    int32  `msgpack:"code"`
	Message string `msgpack:"message"`
}

func (e *ResponseError) Error() string {
	return e.Message
}

// Empty is the params or result of methods that carry none.
type Empty struct{}

// VersionInfo is what the host announces when a client connects, and the result of
// the "version" method.
type VersionInfo struct {
	Version         string `msgpack:"version"`
	ProtocolVersion uint32 `msgpack:"protocol_version"`
}

// HostnameResult is the result of "gethostname".
type HostnameResult struct {
	Value string `msgpack:"value"`
}

// ServeParams asks the host to make a VS Code Server available and attach it to a
// socket id, over which "servermsg" then carries the connection's bytes.
type ServeParams struct {
	SocketID uint16 `msgpack:"socket_id"`
	// CommitID selects the server build. It must match the editor's commit.
	CommitID *string `msgpack:"commit_id"`
	Quality  string  `msgpack:"quality"`
	// Extensions to install into the server. The CLI requires the key to be present.
	Extensions []string `msgpack:"extensions"`
	// ConnectionToken is the token the client would like the server to use.
	ConnectionToken  *string `msgpack:"connection_token,omitempty"`
	UseLocalDownload bool    `msgpack:"use_local_download,omitempty"`
	// Compress asks for compressed server messages in both directions.
	Compress bool `msgpack:"compress,omitempty"`

	// The vst_ fields are extensions of this project, not part of the CLI protocol; the
	// CLI ignores fields it does not know. Version and Release name the editor release
	// for hosts whose server downloads are keyed by version instead of commit; ServerApp
	// is the editor's serverApplicationName, which tells VS Code from VSCodium, Cursor
	// or Antigravity IDE; IDEVersion is Antigravity IDE's own version (ideVersion).
	Version    string `msgpack:"vst_version,omitempty"`
	Release    string `msgpack:"vst_release,omitempty"`
	ServerApp  string `msgpack:"vst_server_app,omitempty"`
	IDEVersion string `msgpack:"vst_ide_version,omitempty"`
}

// ServerMessage carries bytes of one attached server connection, in either direction.
type ServerMessage struct {
	SocketID uint16 `msgpack:"i"`
	Body     []byte `msgpack:"body"`
}

// ServerClosed tells the client that the server side of a socket id has closed.
type ServerClosed struct {
	SocketID uint16 `msgpack:"i"`
}

// ServerLog is a line of server installation or startup output.
type ServerLog struct {
	Line  string `msgpack:"line"`
	Level uint8  `msgpack:"level"`
}

// ConnectionToken returns the connection token a host gives its VS Code Server when the
// client does not ask for one: the unpadded URL-safe base64 of the SHA-256 of the
// tunnel id (protocol version 3). Clients compute the same value.
func ConnectionToken(tunnelID string) string {
	sum := sha256.Sum256([]byte(tunnelID))
	token := base64.RawURLEncoding.EncodeToString(sum[:])
	if token[0] == '-' {
		// The CLI does this so the token is not mistaken for a command line flag.
		token = "a" + token
	}
	return token
}

// Conn reads and writes control messages on a byte stream. Read must be called from one
// goroutine at a time; the write methods may be called concurrently.
type Conn struct {
	decoder *msgpack.Decoder

	writeMu sync.Mutex
	writer  io.Writer
}

// NewConn wraps a stream.
func NewConn(stream io.ReadWriter) *Conn {
	return &Conn{decoder: msgpack.NewDecoder(stream), writer: stream}
}

// Read returns the next message.
func (c *Conn) Read() (*Message, error) {
	var message Message
	if err := c.decoder.Decode(&message); err != nil {
		return nil, err
	}
	return &message, nil
}

// Notify sends a notification.
func (c *Conn) Notify(method string, params any) error {
	encoded, err := Marshal(params)
	if err != nil {
		return err
	}
	return c.write(&Message{Method: method, Params: encoded})
}

// Request sends a request. The response arrives through Read with the same id.
func (c *Conn) Request(id uint32, method string, params any) error {
	encoded, err := Marshal(params)
	if err != nil {
		return err
	}
	return c.write(&Message{ID: &id, Method: method, Params: encoded})
}

// Reply sends the successful result of the request with the given id.
func (c *Conn) Reply(id uint32, result any) error {
	encoded, err := Marshal(result)
	if err != nil {
		return err
	}
	return c.write(&Message{ID: &id, Result: encoded})
}

// ReplyError sends the failure of the request with the given id.
func (c *Conn) ReplyError(id uint32, message string) error {
	return c.write(&Message{ID: &id, Error: &ResponseError{Code: ErrorCodeFailure, Message: message}})
}

func (c *Conn) write(message *Message) error {
	encoded, err := Marshal(message)
	if err != nil {
		return err
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	// One Write per message keeps messages whole when several goroutines send.
	_, err = c.writer.Write(encoded)
	return err
}

// Marshal encodes a value the way the CLI does: structs as maps keyed by field name,
// integers in their shortest form.
func Marshal(value any) ([]byte, error) {
	var buf bytes.Buffer
	encoder := msgpack.NewEncoder(&buf)
	encoder.UseCompactInts(true)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Unmarshal decodes params or a result into a value.
func Unmarshal(raw msgpack.RawMessage, into any) error {
	return msgpack.Unmarshal(raw, into)
}
