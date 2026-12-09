package agent

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// distributionServer serves the fake server archive under every path except those
// starting with /missing, and records the paths asked for.
func distributionServer(t *testing.T) (base string, paths func() []string) {
	t.Helper()
	archive := tarGz(t, serverArchive(buildFakeServer(t)))
	var mu sync.Mutex
	var seen []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.URL.Path)
		mu.Unlock()
		if strings.HasPrefix(r.URL.Path, "/missing") {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(archive)
	}))
	t.Cleanup(server.Close)
	return server.URL, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(seen)
	}
}

func testArch() string {
	if runtime.GOARCH == "amd64" {
		return "x64"
	}
	return runtime.GOARCH
}

func newDistributionInstaller(t *testing.T, base string, accept []string) (*Installer, string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("servers are not launched on Windows")
	}
	home := t.TempDir()
	for _, folder := range []string{".vscode-server", ".vscodium-server", ".antigravity-ide-server"} {
		stopServers(t, filepath.Join(home, folder, "servers"))
	}
	installer, err := NewInstaller(InstallerConfig{
		Home:           home,
		AcceptLicenses: accept,
		StartTimeout:   10 * time.Second,
		Logger:         quietLogger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	installer.dists = []Distribution{
		{
			Name: "vscodium", ServerApp: "codium-server", DataFolder: ".vscodium-server",
			DownloadURLs: []string{base + "/codium/${version}${release}"}, Binary: fakeBinaryName,
		},
		{
			Name: "vscode", ServerApp: "code-server", DataFolder: ".vscode-server",
			DownloadURLs: []string{base + "/missing/${commit}", base + "/vscode/${quality}/${commit}/${os}-${arch}"},
			Binary:       fakeBinaryName, License: true,
		},
		{
			Name: "antigravity", ServerApp: "antigravity-ide-server", DataFolder: ".antigravity-ide-server",
			DownloadURLs: []string{base + "/ag/${ide_version}-${commit}/${arch}"},
			Arch:         map[string]string{testArch(): "renamed"},
			Binary:       fakeBinaryName, License: true,
		},
	}
	return installer, home
}

func TestInstallerPicksTheEditorsDistribution(t *testing.T) {
	base, paths := distributionServer(t)
	installer, home := newDistributionInstaller(t, base, []string{"vscode", "antigravity"})

	cases := []struct {
		name, serverApp, ideVersion, folder, path string
		license                                   bool
	}{
		// An editor that does not say which it is gets the default, VSCodium.
		{"default", "", "", ".vscodium-server", "/codium/1.2.3", false},
		// The first mirror fails; the next one is used.
		{"vscode", "code-server", "", ".vscode-server", "/vscode/stable/" + testCommit + "/" + runtime.GOOS + "-" + testArch(), true},
		{"antigravity", "antigravity-ide-server", "2.10.0", ".antigravity-ide-server", "/ag/2.10.0-" + testCommit + "/renamed", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			request := testRequest("token-" + tc.name)
			request.ServerApp, request.IDEVersion = tc.serverApp, tc.ideVersion
			var logged []string
			request.Log = func(line string) { logged = append(logged, line) }
			socket, err := installer.Ensure(testContext(t), request)
			if err != nil {
				t.Fatal(err)
			}
			if got := readGreeting(t, socket); got != "token-"+tc.name {
				t.Errorf("the server was given token %q", got)
			}
			if !slices.Contains(paths(), tc.path) {
				t.Errorf("downloads %q lack %s", paths(), tc.path)
			}
			binary := filepath.Join(home, tc.folder, "servers", "stable-"+testCommit, "server", "bin", fakeBinaryName)
			if _, err := os.Stat(binary); err != nil {
				t.Errorf("not installed in the editor's server folder: %v", err)
			}
			args, _ := os.ReadFile(socket + ".args")
			if got := strings.Contains(string(args), "--accept-server-license-terms"); got != tc.license {
				t.Errorf("--accept-server-license-terms passed: %v, want %v (%q)", got, tc.license, args)
			}
			if tc.name == "vscode" && !slices.ContainsFunc(logged, func(line string) bool { return strings.Contains(line, "trying the next mirror") }) {
				t.Errorf("the failed mirror was not reported: %q", logged)
			}
		})
	}
}

func TestInstallerRefusesServersItMayNotStart(t *testing.T) {
	base, paths := distributionServer(t)
	installer, _ := newDistributionInstaller(t, base, []string{"antigravity"})

	for _, tc := range []struct {
		name, serverApp, ideVersion, want string
	}{
		{"license not accepted", "code-server", "", "-accept-server-license-terms=vscode"},
		{"unknown editor", "someone-server", "", "does not know where to download someone-server builds"},
		{"no IDE version", "antigravity-ide-server", "", "did not report its IDE version"},
		{"bad server name", "../code-server", "", "invalid server application name"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := testRequest("token")
			request.ServerApp, request.IDEVersion = tc.serverApp, tc.ideVersion
			_, err := installer.Ensure(testContext(t), request)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got %v, want an error containing %q", err, tc.want)
			}
		})
	}
	if len(paths()) != 0 {
		t.Errorf("refused requests downloaded %q", paths())
	}
}

func TestInstallerWithDirPutsEachDistributionInItsOwnFolder(t *testing.T) {
	base, _ := distributionServer(t)
	dir := t.TempDir()
	stopServers(t, filepath.Join(dir, "codium-server"))
	installer, err := NewInstaller(InstallerConfig{Dir: dir, StartTimeout: 10 * time.Second, Logger: quietLogger()})
	if err != nil {
		t.Fatal(err)
	}
	installer.dists = []Distribution{{
		Name: "vscodium", ServerApp: "codium-server", DataFolder: ".vscodium-server",
		DownloadURLs: []string{base + "/codium"}, Binary: fakeBinaryName,
	}}
	if _, err := installer.Ensure(testContext(t), testRequest("token")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "codium-server", "stable-"+testCommit, "server", "bin", fakeBinaryName)); err != nil {
		t.Error(err)
	}
}

func TestNewInstallerChecksItsConfiguration(t *testing.T) {
	for name, cfg := range map[string]InstallerConfig{
		"no directory":          {},
		"URL without binary":    {Home: "/h", DownloadURL: "https://x"},
		"binary without URL":    {Home: "/h", Binary: "code-server"},
		"unknown default":       {Home: "/h", Default: "notepad"},
		"binary that is a path": {Home: "/h", DownloadURL: "https://x", Binary: "../x"},
		"default not accepted":  {Home: "/h", Default: "cursor", AcceptLicenses: []string{"vscode"}},
	} {
		if _, err := NewInstaller(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestParseLicenses(t *testing.T) {
	for value, want := range map[string]struct {
		custom bool
		names  []string
	}{
		"":                           {},
		"false":                      {},
		"true":                       {custom: true, names: []string{"vscode"}},
		"cursor":                     {names: []string{"cursor"}},
		"vscode, antigravity,vscode": {names: []string{"vscode", "antigravity"}},
	} {
		custom, names, err := ParseLicenses(value)
		if err != nil || custom != want.custom || !slices.Equal(names, want.names) {
			t.Errorf("ParseLicenses(%q) = %v, %q, %v; want %v, %q", value, custom, names, err, want.custom, want.names)
		}
	}
	for _, bad := range []string{"vscodium", "emacs", "vscode,"} {
		if _, _, err := ParseLicenses(bad); err == nil {
			t.Errorf("ParseLicenses(%q) accepted", bad)
		}
	}
}

// The built-in download URLs, as checked against the real download sites in December
// 2026 (Antigravity IDE 2.10.0, Cursor 3.33.38).
func TestBuiltInDistributionURLs(t *testing.T) {
	request := ServerRequest{Commit: testCommit, Quality: "stable", Version: "1.107.0", IDEVersion: "2.10.0"}
	arch := testArch()
	want := map[string]string{
		"code-server":            "https://update.code.visualstudio.com/commit:" + testCommit + "/server-" + runtime.GOOS + "-" + arch + "/stable",
		"cursor-server":          "https://downloads.cursor.com/remote-releases/" + testCommit + "/vscode-reh-" + runtime.GOOS + "-" + arch + ".tar.gz",
		"antigravity-ide-server": "https://edgedl.me.gvt1.com/edgedl/release2/j0qc3/antigravity/stable/2.10.0-" + testCommit + "/" + runtime.GOOS + "-" + strings.Replace(arch, "arm64", "arm", 1) + "/Antigravity%20IDE-reh.tar.gz",
	}
	for app, url := range want {
		dist, ok := distributionByServerApp(Distributions, app)
		if !ok {
			t.Fatalf("no distribution for %s", app)
		}
		if got := downloadURL(dist.DownloadURLs[0], dist, request); got != url {
			t.Errorf("%s: got %s, want %s", app, got, url)
		}
	}
	for _, dist := range Distributions {
		if dist.Binary != dist.ServerApp || !strings.HasPrefix(dist.DataFolder, ".") || len(dist.DownloadURLs) == 0 {
			t.Errorf("inconsistent distribution %+v", dist)
		}
	}
}
