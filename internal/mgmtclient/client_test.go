package mgmtclient

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

// A token file is read before every request, so a rotated token is used at once.
func TestFileTokenIsReadForEveryRequest(t *testing.T) {
	var seen []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Header.Get("Authorization"))
		_, _ = w.Write([]byte(`{"tunnelId":"t1"}`))
	}))
	defer server.Close()

	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte("first\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	client, err := NewWithTokenSource(server.URL, FileToken(path), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.GetTunnel(t.Context(), "t1"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("second"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := client.GetTunnel(t.Context(), "t1"); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 2 || seen[0] != "Bearer first" || seen[1] != "Bearer second" {
		t.Fatalf("Authorization headers = %q", seen)
	}

	if err := os.WriteFile(path, []byte(" \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := client.GetTunnel(t.Context(), "t1"); err == nil {
		t.Error("an empty token file must fail the request")
	}
	if _, err := NewWithTokenSource(server.URL, nil, nil); err == nil {
		t.Error("a nil token source must be refused")
	}
}
