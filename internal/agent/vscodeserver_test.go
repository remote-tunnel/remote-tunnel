package agent

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

const fakeBinaryName = "fake-server"

var (
	buildOnce  sync.Once
	fakeBinary string
	buildErr   error
)

// buildFakeServer compiles testdata/fakeserver once per test run.
func buildFakeServer(t *testing.T) []byte {
	t.Helper()
	buildOnce.Do(func() {
		dir, err := os.MkdirTemp("", "fakeserver")
		if err != nil {
			buildErr = err
			return
		}
		fakeBinary = filepath.Join(dir, fakeBinaryName)
		out, err := exec.Command("go", "build", "-o", fakeBinary, "./testdata/fakeserver").CombinedOutput()
		if err != nil {
			buildErr = err
			fakeBinary = string(out)
		}
	})
	if buildErr != nil {
		t.Fatalf("building the fake server: %v\n%s", buildErr, fakeBinary)
	}
	data, err := os.ReadFile(fakeBinary)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

type archiveEntry struct {
	name     string
	body     []byte
	mode     int64
	dir      bool
	linkname string
	hardlink bool
	global   bool // a PAX global header, as git archive writes first
}

func tarGz(t *testing.T, entries []archiveEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, entry := range entries {
		header := &tar.Header{Name: entry.name, Mode: entry.mode, Size: int64(len(entry.body)), Typeflag: tar.TypeReg}
		switch {
		case entry.global:
			header = &tar.Header{Name: "pax_global_header", Typeflag: tar.TypeXGlobalHeader,
				PAXRecords: map[string]string{"comment": "0123456789abcdef"}, Format: tar.FormatPAX}
		case entry.dir:
			header.Typeflag, header.Size = tar.TypeDir, 0
		case entry.hardlink:
			header.Typeflag, header.Linkname, header.Size = tar.TypeLink, entry.linkname, 0
		case entry.linkname != "":
			header.Typeflag, header.Linkname, header.Size = tar.TypeSymlink, entry.linkname, 0
		}
		if err := tw.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if header.Typeflag == tar.TypeReg {
			if _, err := tw.Write(entry.body); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func zipArchive(t *testing.T, entries []archiveEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, entry := range entries {
		header := &zip.FileHeader{Name: entry.name, Method: zip.Deflate}
		switch {
		case entry.dir:
			header.Name = strings.TrimSuffix(entry.name, "/") + "/"
			header.SetMode(0o755 | os.ModeDir)
		case entry.linkname != "":
			header.SetMode(0o777 | os.ModeSymlink)
			entry.body = []byte(entry.linkname)
		default:
			header.SetMode(os.FileMode(entry.mode))
		}
		w, err := zw.CreateHeader(header)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(entry.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// serverArchive is a server archive the way the real ones are laid out: one top-level
// folder holding bin/<binary> and some resources.
func serverArchive(binary []byte) []archiveEntry {
	return []archiveEntry{
		{name: "vscode-server-test/", dir: true},
		{name: "vscode-server-test/bin/" + fakeBinaryName, body: binary, mode: 0o755},
		{name: "vscode-server-test/product.json", body: []byte(`{"commit":"test"}`), mode: 0o644},
		{name: "vscode-server-test/node_modules/x/index.js", body: []byte("module.exports = 1"), mode: 0o644},
		{name: "vscode-server-test/bin/helper", linkname: fakeBinaryName},
	}
}

// archiveServer serves one archive and counts downloads. The URL template it returns
// carries the placeholders the installer fills in.
func archiveServer(t *testing.T, archive []byte) (urlTemplate string, downloads *atomic.Int32, lastPath *atomic.Value) {
	t.Helper()
	downloads, lastPath = &atomic.Int32{}, &atomic.Value{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		downloads.Add(1)
		lastPath.Store(r.URL.Path)
		_, _ = w.Write(archive)
	}))
	t.Cleanup(server.Close)
	return server.URL + "/${quality}/${commit}/${os}-${arch}/${version}", downloads, lastPath
}

// stopServers kills the fake servers started under dir. They are started detached on
// purpose, so the test must clean them up itself.
func stopServers(t *testing.T, dir string) {
	t.Helper()
	t.Cleanup(func() {
		records, _ := filepath.Glob(filepath.Join(dir, "*", "running.json"))
		for _, recordPath := range records {
			record, ok := readRecord(recordPath)
			if !ok {
				continue
			}
			if pid, err := os.ReadFile(record.Socket + ".pid"); err == nil {
				if n, err := strconv.Atoi(string(pid)); err == nil {
					_ = syscall.Kill(n, syscall.SIGKILL)
				}
			}
			_ = os.Remove(record.Socket)
			_ = os.Remove(record.Socket + ".pid")
			_ = os.Remove(record.Socket + ".args")
		}
	})
}

func newTestInstaller(t *testing.T, urlTemplate string, accept bool) (*Installer, string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("servers are not launched on Windows")
	}
	dir := t.TempDir()
	stopServers(t, dir)
	installer, err := NewInstaller(InstallerConfig{
		Dir:           dir,
		DownloadURL:   urlTemplate,
		Binary:        fakeBinaryName,
		AcceptLicense: accept,
		StartTimeout:  10 * time.Second,
		Logger:        quietLogger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return installer, dir
}

func testRequest(token string) ServerRequest {
	return ServerRequest{Commit: testCommit, Quality: "stable", Version: "1.2.3", ConnectionToken: token}
}

// readGreeting connects to a fake server and returns the token it reports.
func readGreeting(t *testing.T, socket string) string {
	t.Helper()
	conn, err := net.Dial("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSuffix(strings.TrimPrefix(line, "token="), "\n")
}

func TestInstallerDownloadsAndStartsAServer(t *testing.T) {
	binary := buildFakeServer(t)
	for name, archive := range map[string][]byte{
		"tar.gz": tarGz(t, append([]archiveEntry{{global: true}}, serverArchive(binary)...)),
		"zip":    zipArchive(t, serverArchive(binary)),
	} {
		t.Run(name, func(t *testing.T) {
			urlTemplate, downloads, lastPath := archiveServer(t, archive)
			installer, dir := newTestInstaller(t, urlTemplate, true)

			var logged []string
			request := testRequest("secret-token")
			request.Log = func(line string) { logged = append(logged, line) }
			socket, err := installer.Ensure(testContext(t), request)
			if err != nil {
				t.Fatal(err)
			}
			if got := readGreeting(t, socket); got != "secret-token" {
				t.Errorf("the server was given token %q", got)
			}

			arch := runtime.GOARCH
			if arch == "amd64" {
				arch = "x64"
			}
			if want := "/stable/" + testCommit + "/" + runtime.GOOS + "-" + arch + "/1.2.3"; lastPath.Load() != want {
				t.Errorf("download path = %v, want %s", lastPath.Load(), want)
			}
			args, _ := os.ReadFile(socket + ".args")
			for _, want := range []string{"--start-server", "--enable-remote-auto-shutdown", "--socket-path=" + socket, "--accept-server-license-terms"} {
				if !strings.Contains(string(args), want) {
					t.Errorf("server arguments %q lack %s", args, want)
				}
			}
			// The token is handed over in a file, never on the command line.
			if strings.Contains(string(args), "secret-token") {
				t.Error("the connection token appears on the server's command line")
			}
			installed := filepath.Join(dir, "stable-"+testCommit, "server")
			if link, err := os.Readlink(filepath.Join(installed, "bin", "helper")); err != nil || link != fakeBinaryName {
				t.Errorf("symlink in the archive: %q, %v", link, err)
			}
			if info, err := os.Stat(filepath.Join(installed, "node_modules", "x", "index.js")); err != nil || info.Size() != 18 {
				t.Errorf("nested file in the archive: %v", err)
			}
			if len(logged) < 2 {
				t.Errorf("progress lines = %q", logged)
			}

			// A second request for the same build reuses the running server.
			again, err := installer.Ensure(testContext(t), testRequest("secret-token"))
			if err != nil || again != socket {
				t.Errorf("second Ensure = %q, %v; want the running server %q", again, err, socket)
			}
			if downloads.Load() != 1 {
				t.Errorf("downloads = %d, want 1", downloads.Load())
			}
			// A different token cannot be served by that server.
			if _, err := installer.Ensure(testContext(t), testRequest("other-token")); err == nil {
				t.Error("a running server must not be handed to a client with another token")
			}
		})
	}
}

func TestInstallerRestartsAServerThatStopped(t *testing.T) {
	urlTemplate, downloads, _ := archiveServer(t, tarGz(t, serverArchive(buildFakeServer(t))))
	installer, _ := newTestInstaller(t, urlTemplate, false)

	first, err := installer.Ensure(testContext(t), testRequest("token"))
	if err != nil {
		t.Fatal(err)
	}
	args, _ := os.ReadFile(first + ".args")
	if strings.Contains(string(args), "--accept-server-license-terms") {
		t.Error("the license was accepted without AcceptLicense")
	}
	pid, _ := os.ReadFile(first + ".pid")
	n, _ := strconv.Atoi(string(pid))
	if err := syscall.Kill(n, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for socketAlive(first) && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}

	// The installation is kept; only the process is started again.
	second, err := installer.Ensure(testContext(t), testRequest("token"))
	if err != nil {
		t.Fatal(err)
	}
	if second == first {
		t.Error("the stopped server's socket was handed out again")
	}
	if got := readGreeting(t, second); got != "token" {
		t.Errorf("restarted server token = %q", got)
	}
	if downloads.Load() != 1 {
		t.Errorf("downloads = %d, want 1", downloads.Load())
	}
}

func TestInstallerConcurrentRequestsInstallOnce(t *testing.T) {
	urlTemplate, downloads, _ := archiveServer(t, tarGz(t, serverArchive(buildFakeServer(t))))
	installer, _ := newTestInstaller(t, urlTemplate, false)

	sockets := make(chan string, 6)
	var wg sync.WaitGroup
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			socket, err := installer.Ensure(context.Background(), testRequest("token"))
			if err != nil {
				t.Error(err)
			}
			sockets <- socket
		}()
	}
	wg.Wait()
	close(sockets)
	first := <-sockets
	for socket := range sockets {
		if socket != first {
			t.Errorf("concurrent requests got different servers: %q and %q", first, socket)
		}
	}
	if downloads.Load() != 1 {
		t.Errorf("downloads = %d, want 1", downloads.Load())
	}
}

func TestInstallerRejectsHostileArchives(t *testing.T) {
	binary := buildFakeServer(t)
	escapeTarget := filepath.Join(t.TempDir(), "escaped")
	cases := map[string][]byte{
		"tar path traversal":   tarGz(t, append(serverArchive(binary), archiveEntry{name: "../../escaped", body: []byte("x"), mode: 0o644})),
		"tar absolute path":    tarGz(t, append(serverArchive(binary), archiveEntry{name: escapeTarget, body: []byte("x"), mode: 0o644})),
		"tar symlink escape":   tarGz(t, append(serverArchive(binary), archiveEntry{name: "vscode-server-test/out", linkname: "../../../../etc"})),
		"tar absolute symlink": tarGz(t, append(serverArchive(binary), archiveEntry{name: "vscode-server-test/out", linkname: "/etc/passwd"})),
		"tar hard link":        tarGz(t, append(serverArchive(binary), archiveEntry{name: "vscode-server-test/hl", linkname: "/etc/passwd", hardlink: true})),
		"zip path traversal":   zipArchive(t, append(serverArchive(binary), archiveEntry{name: "../escaped", body: []byte("x"), mode: 0o644})),
		"zip symlink escape":   zipArchive(t, append(serverArchive(binary), archiveEntry{name: "vscode-server-test/out", linkname: "../../.."})),
		"no server binary":     tarGz(t, []archiveEntry{{name: "other/bin/something", body: []byte("x"), mode: 0o755}}),
		"not an archive":       []byte("<html>not found</html>"),
	}
	for name, archive := range cases {
		t.Run(name, func(t *testing.T) {
			urlTemplate, _, _ := archiveServer(t, archive)
			installer, dir := newTestInstaller(t, urlTemplate, false)
			if _, err := installer.Ensure(testContext(t), testRequest("token")); err == nil {
				t.Fatal("Ensure must fail")
			}
			if _, err := os.Stat(escapeTarget); err == nil {
				t.Fatal("a file was written outside the installation directory")
			}
			if _, err := os.Stat(filepath.Join(dir, "stable-"+testCommit, "server")); err == nil {
				t.Error("a failed installation was left in place")
			}
		})
	}
}

func TestInstallerReportsServerThatDoesNotStart(t *testing.T) {
	urlTemplate, _, _ := archiveServer(t, tarGz(t, serverArchive(buildFakeServer(t))))

	t.Run("exits", func(t *testing.T) {
		t.Setenv("FAKE_SERVER_MODE", "exit")
		installer, _ := newTestInstaller(t, urlTemplate, false)
		_, err := installer.Ensure(testContext(t), testRequest("token"))
		if err == nil || !strings.Contains(err.Error(), "refusing to start") {
			t.Fatalf("Ensure returned %v, want the server's own output", err)
		}
	})
	t.Run("hangs", func(t *testing.T) {
		t.Setenv("FAKE_SERVER_MODE", "hang")
		installer, _ := newTestInstaller(t, urlTemplate, false)
		installer.cfg.StartTimeout = 300 * time.Millisecond
		_, err := installer.Ensure(testContext(t), testRequest("token"))
		if err == nil || !strings.Contains(err.Error(), "did not listen") {
			t.Fatalf("Ensure returned %v, want a start timeout", err)
		}
	})
}

func TestInstallerValidatesInput(t *testing.T) {
	installer, _ := newTestInstaller(t, "http://127.0.0.1:1/${commit}", false)
	for name, change := range map[string]func(*ServerRequest){
		"short commit":     func(r *ServerRequest) { r.Commit = "abc" },
		"path in commit":   func(r *ServerRequest) { r.Commit = "../" + testCommit[3:] },
		"bad quality":      func(r *ServerRequest) { r.Quality = "Stable/../x" },
		"bad version":      func(r *ServerRequest) { r.Version = "1.0/../../x" },
		"no token":         func(r *ServerRequest) { r.ConnectionToken = "" },
		"download refused": func(*ServerRequest) {},
	} {
		request := testRequest("token")
		change(&request)
		if _, err := installer.Ensure(testContext(t), request); err == nil {
			t.Errorf("%s: Ensure must fail", name)
		}
	}
	for name, cfg := range map[string]InstallerConfig{
		"no dir":          {DownloadURL: "x", Binary: "b"},
		"no url":          {Dir: "d", Binary: "b"},
		"no binary":       {Dir: "d", DownloadURL: "x"},
		"binary with dir": {Dir: "d", DownloadURL: "x", Binary: "../b"},
	} {
		if _, err := NewInstaller(cfg); err == nil {
			t.Errorf("%s: NewInstaller must fail", name)
		}
	}
}

func TestProgressReaderReportsPercentage(t *testing.T) {
	var lines []string
	logf := func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) }
	// One read of everything; the zero last report time makes it report at once.
	p := &progressReader{reader: bytes.NewReader(make([]byte, 3<<20)), total: 4 << 20, logf: logf}
	if _, err := p.Read(make([]byte, 3<<20)); err != nil {
		t.Fatal(err)
	}
	if len(lines) == 0 || lines[0] != "Downloaded 3 of 4 MB (75%)" {
		t.Errorf("known size: got %q", lines)
	}

	lines = nil
	p = &progressReader{reader: bytes.NewReader(make([]byte, 1<<20)), total: -1, logf: logf}
	if _, err := p.Read(make([]byte, 1<<20)); err != nil {
		t.Fatal(err)
	}
	if len(lines) == 0 || lines[0] != "Downloaded 1 MB" {
		t.Errorf("unknown size: got %q", lines)
	}
}
