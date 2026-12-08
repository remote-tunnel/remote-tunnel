package controlproto

import (
	"bytes"
	"io"
	"net"
	"testing"
)

// The byte vectors below are written out by hand from the msgpack specification, in the
// form the CLI's serializer (rmp_serde::to_vec_named) produces: structs as maps keyed
// by field name, integers in their shortest encoding, byte strings as bin.

func fixstr(s string) []byte {
	if len(s) > 31 {
		panic("too long for a fixstr")
	}
	return append([]byte{0xa0 | byte(len(s))}, s...)
}

func join(parts ...[]byte) []byte {
	return bytes.Join(parts, nil)
}

// {"id": nil, "method": "version", "params": {"version": "1.2.3", "protocol_version": 6}}
var versionNotification = join(
	[]byte{0x83},
	fixstr("id"), []byte{0xc0},
	fixstr("method"), fixstr("version"),
	fixstr("params"), []byte{0x82},
	fixstr("version"), fixstr("1.2.3"),
	fixstr("protocol_version"), []byte{0x06},
)

// {"id": 7, "method": "serve", "params": {"socket_id": 300, "commit_id": "abc",
// "quality": "stable", "extensions": [], "connection_token": "tok"}}
var serveRequest = join(
	[]byte{0x83},
	fixstr("id"), []byte{0x07},
	fixstr("method"), fixstr("serve"),
	fixstr("params"), []byte{0x85},
	fixstr("socket_id"), []byte{0xcd, 0x01, 0x2c},
	fixstr("commit_id"), fixstr("abc"),
	fixstr("quality"), fixstr("stable"),
	fixstr("extensions"), []byte{0x90},
	fixstr("connection_token"), fixstr("tok"),
)

// {"id": nil, "method": "servermsg", "params": {"i": 2, "body": <bin 01 02 ff>}}
var serverMessage = join(
	[]byte{0x83},
	fixstr("id"), []byte{0xc0},
	fixstr("method"), fixstr("servermsg"),
	fixstr("params"), []byte{0x82},
	fixstr("i"), []byte{0x02},
	fixstr("body"), []byte{0xc4, 0x03, 0x01, 0x02, 0xff},
)

// {"id": 7, "result": {}}
var emptySuccess = join([]byte{0x82}, fixstr("id"), []byte{0x07}, fixstr("result"), []byte{0x80})

// {"id": 7, "error": {"code": -1, "message": "nope"}}
var failure = join(
	[]byte{0x82},
	fixstr("id"), []byte{0x07},
	fixstr("error"), []byte{0x82},
	fixstr("code"), []byte{0xff},
	fixstr("message"), fixstr("nope"),
)

func TestDecodesMessagesAsTheCLIEncodesThem(t *testing.T) {
	// Several messages back to back, as they arrive on a stream with no length prefix.
	stream := join(versionNotification, serveRequest, serverMessage, emptySuccess, failure)
	conn := NewConn(struct {
		io.Reader
		io.Writer
	}{bytes.NewReader(stream), io.Discard})

	message, err := conn.Read()
	if err != nil || message.ID != nil || message.Method != MethodVersion {
		t.Fatalf("version notification: %+v, %v", message, err)
	}
	var version VersionInfo
	if err := Unmarshal(message.Params, &version); err != nil || version.Version != "1.2.3" || version.ProtocolVersion != 6 {
		t.Fatalf("version params: %+v, %v", version, err)
	}

	message, err = conn.Read()
	if err != nil || message.ID == nil || *message.ID != 7 || message.Method != MethodServe {
		t.Fatalf("serve request: %+v, %v", message, err)
	}
	var serve ServeParams
	if err := Unmarshal(message.Params, &serve); err != nil {
		t.Fatal(err)
	}
	if serve.SocketID != 300 || serve.CommitID == nil || *serve.CommitID != "abc" || serve.Quality != "stable" ||
		serve.Extensions == nil || len(serve.Extensions) != 0 || serve.ConnectionToken == nil || *serve.ConnectionToken != "tok" ||
		serve.Compress || serve.UseLocalDownload {
		t.Fatalf("serve params: %+v", serve)
	}

	message, err = conn.Read()
	if err != nil || message.ID != nil || message.Method != MethodServerMsg {
		t.Fatalf("servermsg: %+v, %v", message, err)
	}
	var data ServerMessage
	if err := Unmarshal(message.Params, &data); err != nil || data.SocketID != 2 || !bytes.Equal(data.Body, []byte{1, 2, 0xff}) {
		t.Fatalf("servermsg params: %+v, %v", data, err)
	}

	message, err = conn.Read()
	if err != nil || message.ID == nil || *message.ID != 7 || message.Method != "" || message.Error != nil || !bytes.Equal(message.Result, []byte{0x80}) {
		t.Fatalf("success response: %+v, %v", message, err)
	}

	message, err = conn.Read()
	if err != nil || message.ID == nil || *message.ID != 7 || message.Error == nil || message.Error.Code != -1 || message.Error.Message != "nope" {
		t.Fatalf("error response: %+v, %v", message, err)
	}

	if _, err := conn.Read(); err != io.EOF {
		t.Fatalf("end of stream: %v", err)
	}
}

func TestEncodesMessagesAsTheCLIDoes(t *testing.T) {
	var out bytes.Buffer
	conn := NewConn(struct {
		io.Reader
		io.Writer
	}{bytes.NewReader(nil), &out})

	commit, connectionToken := "abc", "tok"
	steps := []struct {
		name string
		send func() error
		want []byte
	}{
		{"version notification", func() error {
			return conn.Notify(MethodVersion, VersionInfo{Version: "1.2.3", ProtocolVersion: 6})
		}, versionNotification},
		{"serve request", func() error {
			return conn.Request(7, MethodServe, ServeParams{
				SocketID: 300, CommitID: &commit, Quality: "stable", Extensions: []string{}, ConnectionToken: &connectionToken,
			})
		}, serveRequest},
		{"servermsg notification", func() error {
			return conn.Notify(MethodServerMsg, ServerMessage{SocketID: 2, Body: []byte{1, 2, 0xff}})
		}, serverMessage},
		{"success response", func() error { return conn.Reply(7, Empty{}) }, emptySuccess},
		{"error response", func() error { return conn.ReplyError(7, "nope") }, failure},
	}
	for _, step := range steps {
		out.Reset()
		if err := step.send(); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		if !bytes.Equal(out.Bytes(), step.want) {
			t.Errorf("%s:\n got %x\nwant %x", step.name, out.Bytes(), step.want)
		}
	}
}

func TestConcurrentWritersKeepMessagesWhole(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	writer, reader := NewConn(client), NewConn(server)

	const senders, perSender = 8, 50
	for sender := range senders {
		go func() {
			body := bytes.Repeat([]byte{byte(sender)}, 3000)
			for range perSender {
				if err := writer.Notify(MethodServerMsg, ServerMessage{SocketID: uint16(sender), Body: body}); err != nil {
					return
				}
			}
		}()
	}
	for range senders * perSender {
		message, err := reader.Read()
		if err != nil {
			t.Fatal(err)
		}
		var data ServerMessage
		if err := Unmarshal(message.Params, &data); err != nil {
			t.Fatal(err)
		}
		if len(data.Body) != 3000 || !bytes.Equal(data.Body, bytes.Repeat([]byte{byte(data.SocketID)}, 3000)) {
			t.Fatalf("a message from sender %d arrived mangled", data.SocketID)
		}
	}
}

func TestConnectionToken(t *testing.T) {
	// Unpadded URL-safe base64 of SHA-256("my-tunnel"), computed independently with:
	//   printf %s my-tunnel | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/' '-_' | tr -d '='
	if got, want := ConnectionToken("my-tunnel"), "CNL-uNcA9RyFZWueZrU7PV8neJCUob8YrPeQ54wlP1I"; got != want {
		t.Errorf("ConnectionToken(my-tunnel) = %q, want %q", got, want)
	}
	// A token never starts with a dash, which a command line parser would take for a flag.
	for i := range 2000 {
		token := ConnectionToken("tunnel-" + string(rune('a'+i%26)) + string(rune('0'+i%10)) + string(rune('a'+i/26%26)))
		if token[0] == '-' {
			t.Fatalf("token %q starts with a dash", token)
		}
	}
}
