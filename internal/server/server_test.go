package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/remote-tunnel/remote-tunnel/internal/management"
	"github.com/remote-tunnel/remote-tunnel/internal/token"
)

const testUserToken = "e2e-user-secret-token"

// startServer runs an assembled server on a loopback port and returns its base URL,
// which uses the name "localhost": the SDK leaves that host name alone, while for any
// other it prepends the cluster id of a tunnel to the host.
func startServer(t *testing.T) (*Server, *management.MemoryStore, string) {
	t.Helper()
	httpServer := httptest.NewUnstartedServer(nil)
	port := httpServer.Listener.Addr().(*net.TCPAddr).Port
	baseURL := "http://localhost:" + strconv.Itoa(port)

	store := management.NewMemoryStore()
	tunnelServer, err := New(Config{
		PublicURL:     baseURL,
		Authenticator: management.StaticTokens{testUserToken: {Name: "e2e-user"}},
		SigningKey:    bytes.Repeat([]byte{5}, token.MinKeySize),
		Store:         store,
		PingInterval:  -1,
		Logger:        slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	httpServer.Config.Handler = tunnelServer.Handler()
	httpServer.Start()
	t.Cleanup(func() {
		tunnelServer.Close()
		httpServer.Close()
	})
	return tunnelServer, store, baseURL
}

func TestHandlerRouting(t *testing.T) {
	_, _, baseURL := startServer(t)
	get := func(path, auth string) int {
		req, err := http.NewRequest(http.MethodGet, baseURL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}

	if got := get("/healthz", ""); got != http.StatusOK {
		t.Errorf("/healthz = %d", got)
	}
	if got := get("/tunnels", "Bearer "+testUserToken); got != http.StatusOK {
		t.Errorf("/tunnels as a user = %d", got)
	}
	if got := get("/tunnels", ""); got != http.StatusUnauthorized {
		t.Errorf("/tunnels without credentials = %d", got)
	}
	// The relay is mounted too, and refuses a request without a tunnel access token.
	if got := get("/api/v1/Host/Connect/some-tunnel", ""); got != http.StatusUnauthorized {
		t.Errorf("relay host endpoint without a token = %d", got)
	}
	if got := get("/nothing-here", ""); got != http.StatusNotFound {
		t.Errorf("unknown path = %d", got)
	}
}

func TestNewValidatesConfig(t *testing.T) {
	valid := Config{
		PublicURL:     "https://tunnel.example.com",
		Authenticator: management.StaticTokens{},
		SigningKey:    bytes.Repeat([]byte{5}, token.MinKeySize),
	}
	if _, err := New(valid); err != nil {
		t.Fatalf("a valid config was refused: %v", err)
	}
	for name, change := range map[string]func(*Config){
		"no public url":         func(c *Config) { c.PublicURL = "" },
		"public url with path":  func(c *Config) { c.PublicURL = "https://example.com/tunnels" },
		"public url with query": func(c *Config) { c.PublicURL = "https://example.com?x=1" },
		"websocket public url":  func(c *Config) { c.PublicURL = "wss://example.com" },
		"no authenticator":      func(c *Config) { c.Authenticator = nil },
		"short signing key":     func(c *Config) { c.SigningKey = []byte("short") },
		"oidc without client":   func(c *Config) { c.OIDC = &OIDCSettings{Issuer: "https://dex.example.com"} },
	} {
		cfg := valid
		change(&cfg)
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: New must fail", name)
		}
	}
	for publicURL, want := range map[string]string{
		"http://localhost:8080":       "ws://localhost:8080",
		"https://tunnel.example.com/": "wss://tunnel.example.com",
	} {
		if got, err := relayURLFor(publicURL); err != nil || got != want {
			t.Errorf("relayURLFor(%q) = %q, %v; want %q", publicURL, got, err, want)
		}
	}
}

func TestWellKnown(t *testing.T) {
	read := func(cfg Config) (string, http.Header) {
		t.Helper()
		cfg.PublicURL = "https://tunnel.example.com"
		cfg.Authenticator = management.StaticTokens{}
		cfg.SigningKey = bytes.Repeat([]byte{5}, token.MinKeySize)
		srv, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, WellKnownPath, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s = %d", WellKnownPath, rec.Code)
		}
		return rec.Body.String(), rec.Header()
	}
	// Without OIDC clients ask for a token.
	if body, header := read(Config{}); body != "{}" || header.Get("Content-Type") != "application/json" {
		t.Errorf("without OIDC: %q, %v", body, header)
	}
	oidc := &OIDCSettings{Issuer: "https://dex.example.com", ClientID: "remote-tunnel", Scopes: []string{"openid", "email"}}
	want := `{"oidc":{"issuer":"https://dex.example.com","clientId":"remote-tunnel","scopes":["openid","email"]}}`
	if body, _ := read(Config{OIDC: oidc}); body != want {
		t.Errorf("with OIDC:\n got %s\nwant %s", body, want)
	}
}

// TestEndToEndWithMicrosoftSDK drives the whole server with Microsoft's SDK and no
// stand-ins: its management client creates a tunnel and obtains tokens from the
// management API, then its host and client connect through the relay.
//
// It needs Node.js and the npm dependencies of internal/relay/testdata/sdk, and is
// skipped when either is missing:
//
//	cd internal/relay/testdata/sdk && npm install
func TestEndToEndWithMicrosoftSDK(t *testing.T) {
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

	_, store, baseURL := startServer(t)

	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, node, filepath.Join("testdata", "managed_e2e.js"), baseURL)
	cmd.Env = append(os.Environ(), "NODE_PATH="+modules, "E2E_USER_TOKEN="+testUserToken)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	runErr := cmd.Run()
	if out := strings.TrimSpace(stderr.String()); out != "" && (runErr != nil || testing.Verbose()) {
		t.Logf("driver stderr:\n%s", out)
	}

	var result struct {
		OK             bool     `json:"ok"`
		Error          string   `json:"error"`
		Bytes          int      `json:"bytes"`
		TunnelID       string   `json:"tunnelId"`
		ClusterID      string   `json:"clusterId"`
		TokenScopes    []string `json:"tokenScopes"`
		Endpoints      int      `json:"endpoints"`
		Listed         bool     `json:"listed"`
		Deleted        bool     `json:"deleted"`
		GoneStatus     any      `json:"goneStatus"`
		HostProtocol   string   `json:"hostProtocol"`
		ClientProtocol string   `json:"clientProtocol"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &result); err != nil {
		t.Fatalf("unexpected driver output %q (run error: %v): %v", stdout.String(), runErr, err)
	}
	t.Logf("driver result: %s", strings.TrimSpace(stdout.String()))
	if !result.OK || runErr != nil {
		t.Fatalf("driver failed: %s (run error: %v)", result.Error, runErr)
	}

	if result.ClusterID != management.DefaultClusterID {
		t.Errorf("cluster id = %q", result.ClusterID)
	}
	if strings.Join(result.TokenScopes, ",") != "host,connect" {
		t.Errorf("token scopes handed out = %v, want host then connect", result.TokenScopes)
	}
	if result.Endpoints != 1 {
		t.Errorf("endpoints seen by the client = %d, want 1", result.Endpoints)
	}
	if result.HostProtocol != "tunnel-relay-host" || result.ClientProtocol != "tunnel-relay-client" {
		t.Errorf("negotiated protocols = %q / %q", result.HostProtocol, result.ClientProtocol)
	}
	// The driver deleted its tunnel, so the store is empty again.
	if left, _ := store.ListByOwner(context.Background(), "e2e-user"); len(left) != 0 {
		t.Errorf("tunnels left in the store: %+v", left)
	}
}
