package relay

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestEndToEndWithMicrosoftSDK runs Microsoft's Dev Tunnels SDK host and client against
// the relay: the host forwards a TCP echo server, the client connects to the forwarded
// port, and data makes the round trip through the relay.
//
// It needs Node.js and the npm dependencies of testdata/sdk, and is skipped when either
// is missing:
//
//	cd internal/relay/testdata/sdk && npm install
func TestEndToEndWithMicrosoftSDK(t *testing.T) {
	dir := filepath.Join("testdata", "sdk")
	if _, err := os.Stat(filepath.Join(dir, "node_modules", "@microsoft", "dev-tunnels-connections")); err != nil {
		t.Skip("end-to-end dependencies not installed; run: cd internal/relay/testdata/sdk && npm install")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not found in PATH")
	}

	relay, base := newTestRelay(t, Config{})

	cmd := exec.CommandContext(testContext(t), node, "e2e.js", base, "e2e-tunnel", hostToken, clientToken)
	cmd.Dir = dir
	if os.Getenv("SDK_TRACE") != "" {
		cmd.Env = append(os.Environ(), "SDK_TRACE=1")
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	runErr := cmd.Run()
	if out := strings.TrimSpace(stderr.String()); out != "" && (runErr != nil || testing.Verbose()) {
		t.Logf("driver stderr:\n%s", out)
	}

	var result struct {
		OK             bool   `json:"ok"`
		Error          string `json:"error"`
		Bytes          int    `json:"bytes"`
		HostProtocol   string `json:"hostProtocol"`
		ClientProtocol string `json:"clientProtocol"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &result); err != nil {
		t.Fatalf("unexpected driver output %q (run error: %v): %v", stdout.String(), runErr, err)
	}
	if !result.OK || runErr != nil {
		t.Fatalf("driver failed: %s (run error: %v)", result.Error, runErr)
	}
	t.Logf("echoed %d bytes; host protocol %q, client protocol %q", result.Bytes, result.HostProtocol, result.ClientProtocol)

	// The SDK offers V2 first. The relay only speaks V1, so both ends must have fallen back.
	if result.HostProtocol != HostSubprotocol || result.ClientProtocol != ClientSubprotocol {
		t.Errorf("negotiated protocols = %q / %q, want %q / %q",
			result.HostProtocol, result.ClientProtocol, HostSubprotocol, ClientSubprotocol)
	}
	// Disposing the host closes its relay connection.
	waitFor(t, "host unregistered", func() bool { return relay.hostCount() == 0 })
}
