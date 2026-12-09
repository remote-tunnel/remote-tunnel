package agent

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
)

// ServerRequest identifies the VS Code Server build a client needs. The server must be
// the same build as the client's editor, so the client names it by commit.
type ServerRequest struct {
	Commit  string
	Quality string
	// Version and Release optionally name the editor release, for distributions whose
	// download URLs are keyed by version rather than commit.
	Version string
	Release string
	// ServerApp is the editor's serverApplicationName, which picks the distribution;
	// empty selects the installer's default.
	ServerApp string
	// IDEVersion is the editor's own version where it differs from the VS Code version
	// it is based on (Antigravity IDE's ideVersion).
	IDEVersion string
	// ConnectionToken is the token the server must require from connections.
	ConnectionToken string
	// Log, if set, receives progress lines.
	Log func(line string)
}

// ServerLauncher makes VS Code Servers available.
type ServerLauncher interface {
	// Ensure returns the path of the unix socket of a running server for the request,
	// installing and starting one if needed.
	Ensure(ctx context.Context, request ServerRequest) (socketPath string, err error)
}

const (
	defaultStartTimeout = 30 * time.Second
	// Limits that keep a bad or hostile archive from filling the disk.
	maxArchiveSize   = 1 << 30
	maxInstalledSize = 4 << 30
	maxArchiveFiles  = 200_000
)

var (
	commitPattern  = regexp.MustCompile(`^[0-9a-f]{40}$`)
	qualityPattern = regexp.MustCompile(`^[a-z]{1,20}$`)
	versionPattern = regexp.MustCompile(`^[0-9A-Za-z.]{0,40}$`)
	appPattern     = regexp.MustCompile(`^[a-z0-9-]{0,64}$`)
)

// InstallerConfig configures an Installer. By default the editor that connects picks
// the server from Distributions; DownloadURL and Binary instead name one server for
// every editor.
type InstallerConfig struct {
	// Home is the home directory, under whose distribution folders (~/.vscode-server
	// and so on) servers are installed. Required unless Dir is set.
	Home string
	// Dir, if set, is where servers are installed instead: directly with DownloadURL,
	// otherwise in a subfolder per distribution.
	Dir string
	// DownloadURL, if set, is the URL template of the server archive (tar.gz or zip)
	// for every editor, with the placeholders of Distribution.DownloadURLs.
	DownloadURL string
	// Binary is the name of the server executable in the archive's bin directory, for
	// example "codium-server". Required with DownloadURL.
	Binary string
	// AcceptLicense passes --accept-server-license-terms to the server named by
	// DownloadURL. Set it only after reading and accepting that server's license.
	AcceptLicense bool
	// Default names the distribution for editors that do not name theirs; empty
	// selects "vscodium".
	Default string
	// AcceptLicenses names the distributions whose license was read and accepted.
	// The agent refuses to start the server of another distribution that has one.
	AcceptLicenses []string
	// StartTimeout bounds how long a started server may take to listen. Zero selects a
	// default.
	StartTimeout time.Duration
	// HTTPClient is used for downloads. Nil selects http.DefaultClient.
	HTTPClient *http.Client
	// Logger defaults to slog.Default().
	Logger *slog.Logger
}

// Installer is a ServerLauncher that downloads server archives and runs the servers as
// processes that outlive the agent. A server started with --enable-remote-auto-shutdown
// exits by itself once its clients are gone, so the agent never kills one.
type Installer struct {
	cfg   InstallerConfig
	log   *slog.Logger
	dists []Distribution // Distributions, but for tests

	mu    sync.Mutex
	locks map[string]*sync.Mutex // one per build, so concurrent requests install once
}

// NewInstaller returns an Installer.
func NewInstaller(cfg InstallerConfig) (*Installer, error) {
	if cfg.Dir == "" && cfg.Home == "" {
		return nil, errors.New("agent: a home directory or a server directory is required")
	}
	if (cfg.DownloadURL == "") != (cfg.Binary == "") {
		return nil, errors.New("agent: a server download URL and binary name go together")
	}
	if cfg.Binary != "" && cfg.Binary != filepath.Base(cfg.Binary) {
		return nil, fmt.Errorf("agent: the server binary must be a file name, got %q", cfg.Binary)
	}
	if cfg.Default == "" {
		cfg.Default = "vscodium"
	}
	def, ok := distributionByName(Distributions, cfg.Default)
	if !ok {
		return nil, fmt.Errorf("agent: unknown default server distribution %q; one of %s", cfg.Default, strings.Join(DistributionNames(), ", "))
	}
	if def.License && cfg.DownloadURL == "" && !slices.Contains(cfg.AcceptLicenses, def.Name) {
		return nil, fmt.Errorf("agent: the default server %s is not free software: accept its license with -accept-server-license-terms=%s after reading it, or pick another default", def.Name, def.Name)
	}
	if runtime.GOOS == "windows" {
		return nil, errors.New("agent: launching VS Code Servers is not supported on Windows")
	}
	if cfg.StartTimeout <= 0 {
		cfg.StartTimeout = defaultStartTimeout
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = http.DefaultClient
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	return &Installer{cfg: cfg, log: cfg.Logger, dists: Distributions, locks: make(map[string]*sync.Mutex)}, nil
}

// runningRecord is persisted next to an installed server so that a restarted agent
// finds the server it started earlier.
type runningRecord struct {
	Socket string `json:"socket"`
	// TokenFile is the file the server reads its connection token from.
	TokenFile string `json:"tokenFile"`
}

// Ensure implements ServerLauncher.
func (i *Installer) Ensure(ctx context.Context, request ServerRequest) (string, error) {
	if !commitPattern.MatchString(request.Commit) {
		return "", fmt.Errorf("invalid commit %q", request.Commit)
	}
	if !qualityPattern.MatchString(request.Quality) {
		return "", fmt.Errorf("invalid quality %q", request.Quality)
	}
	if !versionPattern.MatchString(request.Version) || !versionPattern.MatchString(request.Release) || !versionPattern.MatchString(request.IDEVersion) {
		return "", errors.New("invalid version or release")
	}
	if !appPattern.MatchString(request.ServerApp) {
		return "", fmt.Errorf("invalid server application name %q", request.ServerApp)
	}
	dist, err := i.distribution(request)
	if err != nil {
		return "", err
	}
	if request.ConnectionToken == "" {
		return "", errors.New("a connection token is required")
	}
	logf := func(format string, args ...any) {
		line := fmt.Sprintf(format, args...)
		i.log.Info(line, "commit", request.Commit)
		if request.Log != nil {
			request.Log(line)
		}
	}

	key := request.Quality + "-" + request.Commit
	lock := i.lockFor(dist.ServerApp + "/" + key)
	lock.Lock()
	defer lock.Unlock()

	installDir := filepath.Join(i.serversDir(dist), key)
	recordPath := filepath.Join(installDir, "running.json")
	if record, ok := readRecord(recordPath); ok && socketAlive(record.Socket) {
		running, err := os.ReadFile(record.TokenFile)
		if err != nil || strings.TrimSpace(string(running)) != request.ConnectionToken {
			return "", errors.New("a server for this build is already running with a different connection token")
		}
		return record.Socket, nil
	}

	serverDir := filepath.Join(installDir, "server")
	binary := filepath.Join(serverDir, "bin", dist.Binary)
	if _, err := os.Stat(binary); err != nil {
		logf("Downloading VS Code Server %s", request.Commit)
		if err := i.install(ctx, request, dist, installDir, serverDir, logf); err != nil {
			return "", fmt.Errorf("installing the server: %w", err)
		}
	}
	logf("Starting VS Code Server")
	record, err := i.start(ctx, request, installDir, binary, dist.License || i.cfg.AcceptLicense && dist.Name == customDistribution)
	if err != nil {
		return "", fmt.Errorf("starting the server: %w", err)
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(recordPath, encoded, 0o600); err != nil {
		return "", err
	}
	logf("VS Code Server started")
	return record.Socket, nil
}

func (i *Installer) lockFor(key string) *sync.Mutex {
	i.mu.Lock()
	defer i.mu.Unlock()
	lock, ok := i.locks[key]
	if !ok {
		lock = &sync.Mutex{}
		i.locks[key] = lock
	}
	return lock
}

func readRecord(path string) (runningRecord, bool) {
	var record runningRecord
	data, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(data, &record) != nil || record.Socket == "" {
		return runningRecord{}, false
	}
	return record, true
}

func socketAlive(path string) bool {
	conn, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

func randomName(prefix string) (string, error) {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(b[:]), nil
}

// customDistribution names the server given by InstallerConfig.DownloadURL.
const customDistribution = "custom"

// distribution picks the server for a request.
func (i *Installer) distribution(request ServerRequest) (Distribution, error) {
	if i.cfg.DownloadURL != "" {
		return Distribution{
			Name: customDistribution, ServerApp: customDistribution, DataFolder: ".vscode-server",
			DownloadURLs: []string{i.cfg.DownloadURL}, Binary: i.cfg.Binary,
		}, nil
	}
	var dist Distribution
	if request.ServerApp == "" {
		dist, _ = distributionByName(i.dists, i.cfg.Default)
	} else {
		var ok bool
		if dist, ok = distributionByServerApp(i.dists, request.ServerApp); !ok {
			return Distribution{}, fmt.Errorf("this host does not know where to download %s builds; start its agent with -vscode-server-url and -vscode-server-binary", request.ServerApp)
		}
	}
	if dist.License && !slices.Contains(i.cfg.AcceptLicenses, dist.Name) {
		return Distribution{}, fmt.Errorf("%s is not free software, and its license has not been accepted on this host: after reading it, start the agent with -accept-server-license-terms=%s (for a Workspace, list %s in spec.vscode.acceptLicenses)", dist.ServerApp, dist.Name, dist.Name)
	}
	for _, url := range dist.DownloadURLs {
		if strings.Contains(url, "${ide_version}") && request.IDEVersion == "" {
			return Distribution{}, fmt.Errorf("the editor did not report its IDE version, which %s downloads need; update the editor extension", dist.ServerApp)
		}
	}
	return dist, nil
}

// serversDir is where the servers of a distribution are installed.
func (i *Installer) serversDir(dist Distribution) string {
	switch {
	case i.cfg.Dir != "" && dist.Name == customDistribution:
		return i.cfg.Dir
	case i.cfg.Dir != "":
		return filepath.Join(i.cfg.Dir, dist.ServerApp)
	default:
		return filepath.Join(i.cfg.Home, dist.DataFolder, "servers")
	}
}

func downloadURL(template string, dist Distribution, request ServerRequest) string {
	arch := runtime.GOARCH
	if arch == "amd64" {
		arch = "x64"
	}
	if renamed, ok := dist.Arch[arch]; ok {
		arch = renamed
	}
	return strings.NewReplacer(
		"${commit}", request.Commit,
		"${quality}", request.Quality,
		"${version}", request.Version,
		"${release}", request.Release,
		"${ide_version}", request.IDEVersion,
		"${os}", runtime.GOOS,
		"${arch}", arch,
	).Replace(template)
}

// install downloads the archive and unpacks it into serverDir. It unpacks into a
// temporary directory first and renames it into place, so an interrupted installation
// is never mistaken for a complete one.
func (i *Installer) install(ctx context.Context, request ServerRequest, dist Distribution, installDir, serverDir string, logf func(string, ...any)) error {
	if err := os.MkdirAll(installDir, 0o700); err != nil {
		return fmt.Errorf("creating the install directory: %w", err)
	}
	archive, err := os.CreateTemp(installDir, "download-*")
	if err != nil {
		return fmt.Errorf("creating the download file: %w", err)
	}
	defer os.Remove(archive.Name())
	defer archive.Close()

	var url string
	var size int64
	for n, template := range dist.DownloadURLs {
		url = downloadURL(template, dist, request)
		if size, err = i.download(ctx, url, archive, logf); err == nil {
			break
		}
		if ctx.Err() != nil || n == len(dist.DownloadURLs)-1 {
			return err
		}
		logf("Download failed (%v), trying the next mirror", err)
	}

	unpacked, err := os.MkdirTemp(installDir, "unpack-*")
	if err != nil {
		return fmt.Errorf("creating the unpack directory: %w", err)
	}
	defer os.RemoveAll(unpacked)
	if err := extract(archive, size, unpacked); err != nil {
		return fmt.Errorf("unpacking %s: %w", url, err)
	}

	// The server is either at the root of the archive or in its single top-level folder.
	root := unpacked
	if _, err := os.Stat(filepath.Join(root, "bin", dist.Binary)); err != nil {
		entries, readErr := os.ReadDir(unpacked)
		if readErr != nil || len(entries) != 1 || !entries[0].IsDir() {
			return fmt.Errorf("the archive does not contain bin/%s", dist.Binary)
		}
		root = filepath.Join(unpacked, entries[0].Name())
		if _, err := os.Stat(filepath.Join(root, "bin", dist.Binary)); err != nil {
			return fmt.Errorf("the archive does not contain bin/%s", dist.Binary)
		}
	}
	if err := os.RemoveAll(serverDir); err != nil {
		return fmt.Errorf("removing the previous installation: %w", err)
	}
	if err := os.Rename(root, serverDir); err != nil {
		return fmt.Errorf("moving the server into place: %w", err)
	}
	return nil
}

// download writes the archive at url into archive, replacing what an earlier attempt
// left there, and returns its size.
func (i *Installer) download(ctx context.Context, url string, archive *os.File, logf func(string, ...any)) (int64, error) {
	if err := archive.Truncate(0); err != nil {
		return 0, err
	}
	if _, err := archive.Seek(0, io.SeekStart); err != nil {
		return 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, fmt.Errorf("building the request for %s: %w", url, err)
	}
	resp, err := i.cfg.HTTPClient.Do(req)
	if err != nil {
		return 0, fmt.Errorf("downloading %s: %w", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("downloading %s: status %d", url, resp.StatusCode)
	}
	body := &progressReader{reader: resp.Body, total: resp.ContentLength, logf: logf, last: time.Now()}
	size, err := io.Copy(archive, io.LimitReader(body, maxArchiveSize+1))
	if err != nil {
		return 0, fmt.Errorf("downloading %s: %w", url, err)
	}
	if size > maxArchiveSize {
		return 0, fmt.Errorf("the archive at %s is larger than %d bytes", url, maxArchiveSize)
	}
	return size, nil
}

// progressInterval is how often download progress is reported.
const progressInterval = 2 * time.Second

// progressReader reports download progress, so a client waiting for a large server
// sees that something is happening.
type progressReader struct {
	reader io.Reader
	total  int64 // -1 when unknown
	read   int64
	last   time.Time
	logf   func(string, ...any)
}

func (p *progressReader) Read(b []byte) (int, error) {
	n, err := p.reader.Read(b)
	p.read += int64(n)
	if time.Since(p.last) >= progressInterval {
		p.last = time.Now()
		if p.total > 0 {
			p.logf("Downloaded %d of %d MB (%d%%)", p.read>>20, p.total>>20, p.read*100/p.total)
		} else {
			p.logf("Downloaded %d MB", p.read>>20)
		}
	}
	return n, err
}

// extract unpacks a tar.gz or zip archive, told apart by their leading bytes because
// download URLs often carry no file extension.
func extract(archive *os.File, size int64, dest string) error {
	var magic [4]byte
	if _, err := archive.ReadAt(magic[:], 0); err != nil {
		return errors.New("the archive is too short")
	}
	switch {
	case magic[0] == 0x1f && magic[1] == 0x8b:
		if _, err := archive.Seek(0, io.SeekStart); err != nil {
			return err
		}
		return extractTarGz(archive, dest)
	case bytes.Equal(magic[:], []byte("PK\x03\x04")):
		return extractZip(archive, size, dest)
	default:
		return errors.New("the archive is neither a tar.gz nor a zip file")
	}
}

// extraction tracks what has been unpacked so the limits apply to the whole archive.
type extraction struct {
	dest  string
	files int
	bytes int64
}

// target returns where an archive entry goes, refusing names that would leave dest.
func (e *extraction) target(name string) (string, error) {
	name = filepath.FromSlash(name)
	if !filepath.IsLocal(name) {
		return "", fmt.Errorf("archive entry %q escapes the destination", name)
	}
	e.files++
	if e.files > maxArchiveFiles {
		return "", errors.New("the archive has too many entries")
	}
	return filepath.Join(e.dest, name), nil
}

func (e *extraction) writeFile(path string, mode fs.FileMode, content io.Reader) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode.Perm()|0o600)
	if err != nil {
		return err
	}
	written, err := io.Copy(file, io.LimitReader(content, maxInstalledSize-e.bytes+1))
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	e.bytes += written
	if err == nil && e.bytes > maxInstalledSize {
		err = errors.New("the unpacked archive is too large")
	}
	return err
}

// symlink creates a link from an archive, refusing targets that point outside dest.
func (e *extraction) symlink(path, linkTarget string) error {
	relative, err := filepath.Rel(e.dest, filepath.Join(filepath.Dir(path), filepath.FromSlash(linkTarget)))
	if err != nil || filepath.IsAbs(linkTarget) || !filepath.IsLocal(relative) {
		return fmt.Errorf("archive link %q points outside the destination", linkTarget)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.Symlink(linkTarget, path)
}

func extractTarGz(archive io.Reader, dest string) error {
	gz, err := gzip.NewReader(archive)
	if err != nil {
		return err
	}
	defer gz.Close()
	e := &extraction{dest: dest}
	reader := tar.NewReader(gz)
	for {
		header, err := reader.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if filepath.Clean(header.Name) == "." || header.Typeflag == tar.TypeXGlobalHeader {
			// PAX global headers carry metadata for the archive, not a file.
			continue
		}
		path, err := e.target(header.Name)
		if err != nil {
			return err
		}
		switch header.Typeflag {
		case tar.TypeDir:
			err = os.MkdirAll(path, 0o755)
		case tar.TypeReg:
			err = e.writeFile(path, header.FileInfo().Mode(), reader)
		case tar.TypeSymlink:
			err = e.symlink(path, header.Linkname)
		default:
			// Hard links, devices and the like have no place in a server archive.
			err = fmt.Errorf("archive entry %q has an unsupported type", header.Name)
		}
		if err != nil {
			return err
		}
	}
}

func extractZip(archive io.ReaderAt, size int64, dest string) error {
	reader, err := zip.NewReader(archive, size)
	if err != nil {
		return err
	}
	e := &extraction{dest: dest}
	for _, entry := range reader.File {
		path, err := e.target(entry.Name)
		if err != nil {
			return err
		}
		mode := entry.Mode()
		switch {
		case mode.IsDir():
			err = os.MkdirAll(path, 0o755)
		case mode&fs.ModeSymlink != 0:
			err = withZipEntry(entry, func(content io.Reader) error {
				linkTarget, readErr := io.ReadAll(io.LimitReader(content, 4096))
				if readErr != nil {
					return readErr
				}
				return e.symlink(path, string(linkTarget))
			})
		case mode.IsRegular():
			err = withZipEntry(entry, func(content io.Reader) error {
				return e.writeFile(path, mode, content)
			})
		default:
			err = fmt.Errorf("archive entry %q has an unsupported type", entry.Name)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func withZipEntry(entry *zip.File, use func(io.Reader) error) error {
	content, err := entry.Open()
	if err != nil {
		return err
	}
	defer content.Close()
	return use(content)
}

// start launches the server and waits until it accepts connections on its socket.
func (i *Installer) start(ctx context.Context, request ServerRequest, installDir, binary string, acceptLicense bool) (runningRecord, error) {
	// A unix socket path is limited to about a hundred bytes, so it goes in the
	// temporary directory rather than under the install directory.
	socketName, err := randomName("vst-")
	if err != nil {
		return runningRecord{}, err
	}
	socket := filepath.Join(os.TempDir(), socketName+".sock")
	if len(socket) > 100 {
		return runningRecord{}, fmt.Errorf("the socket path %s is too long; set TMPDIR to a shorter directory", socket)
	}
	// The token goes in a file so it does not show up in the process list.
	tokenName, err := randomName("token-")
	if err != nil {
		return runningRecord{}, err
	}
	tokenFile := filepath.Join(installDir, tokenName)
	if err := os.WriteFile(tokenFile, []byte(request.ConnectionToken), 0o600); err != nil {
		return runningRecord{}, err
	}
	// Output goes to a file, not a pipe: the server outlives the agent, and a pipe
	// whose reader has exited would break it.
	logPath := filepath.Join(installDir, "server.log")
	logFile, err := os.OpenFile(logPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return runningRecord{}, err
	}
	defer logFile.Close()

	args := []string{
		"--start-server",
		"--enable-remote-auto-shutdown",
		"--socket-path=" + socket,
		"--connection-token-file=" + tokenFile,
	}
	if acceptLicense {
		args = append(args, "--accept-server-license-terms")
	}
	cmd := exec.Command(binary, args...)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	detach(cmd)
	if err := cmd.Start(); err != nil {
		return runningRecord{}, err
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()

	fail := func(reason string) (runningRecord, error) {
		_ = os.Remove(tokenFile)
		return runningRecord{}, fmt.Errorf("%s; last output: %s", reason, tail(logPath, 2000))
	}
	deadline := time.NewTimer(i.cfg.StartTimeout)
	defer deadline.Stop()
	poll := time.NewTicker(50 * time.Millisecond)
	defer poll.Stop()
	for {
		select {
		case err := <-exited:
			return fail(fmt.Sprintf("the server exited before listening (%v)", err))
		case <-deadline.C:
			_ = cmd.Process.Kill()
			return fail(fmt.Sprintf("the server did not listen within %s", i.cfg.StartTimeout))
		case <-ctx.Done():
			_ = cmd.Process.Kill()
			_ = os.Remove(tokenFile)
			return runningRecord{}, ctx.Err()
		case <-poll.C:
			if socketAlive(socket) {
				return runningRecord{Socket: socket, TokenFile: tokenFile}, nil
			}
		}
	}
}

// tail returns the end of a file, for error messages.
func tail(path string, limit int) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return "(no output)"
	}
	if len(data) > limit {
		data = data[len(data)-limit:]
	}
	if text := strings.TrimSpace(string(data)); text != "" {
		return text
	}
	return "(no output)"
}
