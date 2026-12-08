package agent

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestEndToEndWithMicrosoftSDKClient connects Microsoft's Dev Tunnels SDK client to the
// Go agent through the real server. It checks what the Go-only tests cannot: that an
// SDK client accepts the agent's host key and its SSH server's algorithms, and that the
// port forwarding exchange matches what the SDK expects.
//
// It needs Node.js and the npm dependencies of internal/relay/testdata/sdk, and is
// skipped when either is missing:
//
//	cd internal/relay/testdata/sdk && npm install
func TestEndToEndWithMicrosoftSDKClient(t *testing.T) {
	modules, err := filepath.Abs(filepath.Join("..", "relay", "testdata", "sdk", "node_modules"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(modules, "@microsoft", "dev-tunnels-connections")); err != nil {
		t.Skip("end-to-end dependencies not installed; run: cd internal/relay/testdata/sdk && npm install")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not found in PATH")
	}

	baseURL := startServer(t)
	echoPort := startEcho(t)
	startHost(t, baseURL, echoPort)

	cmd := exec.CommandContext(testContext(t), node, filepath.Join("testdata", "client_e2e.js"),
		baseURL, testTunnelID, strconv.Itoa(echoPort))
	cmd.Env = append(os.Environ(), "NODE_PATH="+modules, "E2E_USER_TOKEN="+testUserToken)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	runErr := cmd.Run()
	if out := strings.TrimSpace(stderr.String()); out != "" && (runErr != nil || testing.Verbose()) {
		t.Logf("driver stderr:\n%s", out)
	}

	var result struct {
		OK               bool   `json:"ok"`
		Error            string `json:"error"`
		Sizes            []int  `json:"sizes"`
		ClusterID        string `json:"clusterId"`
		HostKeyPublished bool   `json:"hostKeyPublished"`
		Ports            []int  `json:"ports"`
		ClientProtocol   string `json:"clientProtocol"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &result); err != nil {
		t.Fatalf("unexpected driver output %q (run error: %v): %v", stdout.String(), runErr, err)
	}
	t.Logf("driver result: %s", strings.TrimSpace(stdout.String()))
	if !result.OK || runErr != nil {
		t.Fatalf("driver failed: %s (run error: %v)", result.Error, runErr)
	}
	if len(result.Sizes) != 2 {
		t.Errorf("connections completed = %d, want 2", len(result.Sizes))
	}
	if !result.HostKeyPublished {
		t.Error("the endpoint did not carry exactly one host public key")
	}
	if len(result.Ports) != 1 || result.Ports[0] != echoPort {
		t.Errorf("ports seen by the client = %v, want [%d]", result.Ports, echoPort)
	}
	if result.ClientProtocol != "tunnel-relay-client" {
		t.Errorf("client protocol = %q", result.ClientProtocol)
	}
}
