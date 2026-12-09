package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/remote-tunnel/remote-tunnel/internal/controlproto"
)

// extensionDirEnv names a compiled checkout of the editor extension.
const extensionDirEnv = "REMOTE_TUNNEL_EXTENSION_DIR"

// TestEndToEndWithTheExtension runs the editor extension's tunnel code, compiled to
// JavaScript and run without VS Code, against the real tunnel server and this agent. The
// agent's VS Code Server is a fake echo server, so the test covers everything between the
// extension's managed connection and the server socket: management API lookup, relay,
// end-to-end SSH, control protocol and the server bridge.
//
// The extension lives in its own repository (remote-tunnel/vscode-extension). Point
// REMOTE_TUNNEL_EXTENSION_DIR at a compiled checkout of it to run this test; it is
// skipped otherwise, and when Node.js is missing. From the root of this repository:
//
//	git clone https://github.com/remote-tunnel/vscode-extension ../vscode-extension
//	npm --prefix ../vscode-extension install
//	npm --prefix ../vscode-extension run compile
//	REMOTE_TUNNEL_EXTENSION_DIR=$PWD/../vscode-extension go test ./internal/agent -run EndToEndWithTheExtension
func TestEndToEndWithTheExtension(t *testing.T) {
	extension := os.Getenv(extensionDirEnv)
	if extension == "" {
		t.Skip(extensionDirEnv + " is not set; see the test's documentation")
	}
	driver := filepath.Join(extension, "out", "test", "e2e", "agentDriver.js")
	if _, err := os.Stat(driver); err != nil {
		t.Fatalf("%s is set but %s does not exist; run: npm install && npm run compile", extensionDirEnv, driver)
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not found in PATH")
	}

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

	cmd := exec.CommandContext(testContext(t), node, driver, baseURL, testTunnelID)
	cmd.Env = append(os.Environ(), "E2E_USER_TOKEN="+testUserToken)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	runErr := cmd.Run()
	if out := strings.TrimSpace(stderr.String()); out != "" && (runErr != nil || testing.Verbose()) {
		t.Logf("driver stderr:\n%s", out)
	}
	var result struct {
		OK               bool     `json:"ok"`
		Error            string   `json:"error"`
		Intact           []bool   `json:"intact"`
		ListedOnline     bool     `json:"listedOnline"`
		MissingRetryable *bool    `json:"missingRetryable"`
		HostLogs         []string `json:"hostLogs"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &result); err != nil {
		t.Fatalf("unexpected driver output %q (run error: %v): %v", stdout.String(), runErr, err)
	}
	t.Logf("driver result: %s", strings.TrimSpace(stdout.String()))
	if !result.OK || runErr != nil {
		t.Fatalf("driver failed: %s (run error: %v)", result.Error, runErr)
	}
	if len(result.Intact) != 2 {
		t.Errorf("server sockets completed = %d, want 2", len(result.Intact))
	}
	// The launcher's progress reaches the extension as serverlog notifications.
	if len(result.HostLogs) == 0 || !strings.Contains(result.HostLogs[0], "installing") {
		t.Errorf("host log lines seen by the extension = %q", result.HostLogs)
	}

	request := launcher.last(t)
	if request.Commit != "0123456789abcdef0123456789abcdef01234567" || request.Quality != "stable" ||
		request.Version != "1.2.3" || request.Release != "45" ||
		request.ServerApp != "antigravity-ide-server" || request.IDEVersion != "2.10.0" {
		t.Errorf("server request = %+v", request)
	}
	// The extension sends no token, so both sides use the one derived from the tunnel id.
	if request.ConnectionToken != controlproto.ConnectionToken(testTunnelID) {
		t.Errorf("connection token = %q, want the one derived from the tunnel id", request.ConnectionToken)
	}
}
