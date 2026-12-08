// Command tunnel-agent runs a tunnel host: it connects out to a tunnel server and
// exposes local TCP ports to the clients of its tunnel.
//
// It only makes outbound connections, so it works behind NAT and inside a Kubernetes
// pod. An HTTP proxy is picked up from the usual HTTPS_PROXY / NO_PROXY variables.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"github.com/remote-tunnel/remote-tunnel/internal/agent"
)

// tokenEnv holds the user token when no -token-file is given.
const tokenEnv = "VSTUNNEL_TOKEN"

// defaultServerURL is where VSCodium publishes its server builds. Since VSCodium 1.99 a
// release is named by the editor version immediately followed by product.json's release
// number, both of which the editor extension sends.
const defaultServerURL = "https://github.com/VSCodium/vscodium/releases/download/${version}${release}/vscodium-reh-${os}-${arch}-${version}${release}.tar.gz"

func main() {
	if err := run(); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(os.Stderr, "tunnel-agent:", err)
		os.Exit(1)
	}
}

func run() error {
	var ports []int
	var (
		tunnelServer = flag.String("server", "", "base URL of the tunnel server, e.g. https://tunnel.example.com (required)")
		tunnelID     = flag.String("tunnel", "", "tunnel id; defaults to a name derived from the host name")
		name         = flag.String("name", "", "display name of the tunnel")
		tokenFile    = flag.String("token-file", "", "file with the user token; defaults to the "+tokenEnv+" environment variable")
		debug        = flag.Bool("debug", false, "enable debug logging")

		vscode        = flag.Bool("vscode", false, "serve the VS Code CLI control protocol so editors can have VS Code Servers started on this host")
		serverDir     = flag.String("vscode-server-dir", "", "where VS Code Servers are installed; defaults to ~/.vstunnel/servers")
		serverURL     = flag.String("vscode-server-url", defaultServerURL, "URL template of the server archive; placeholders: ${commit} ${quality} ${version} ${release} ${os} ${arch}")
		serverBinary  = flag.String("vscode-server-binary", "codium-server", "name of the server executable in the archive's bin directory")
		acceptLicense = flag.Bool("accept-server-license-terms", false, "pass --accept-server-license-terms to servers; only after reading and accepting the license of the server being downloaded")
	)
	flag.Func("port", "local TCP port to expose on 127.0.0.1; may be repeated", func(value string) error {
		port, err := strconv.Atoi(value)
		if err != nil || port < 1 || port > 65535 {
			return fmt.Errorf("not a port number: %q", value)
		}
		ports = append(ports, port)
		return nil
	})
	flag.Parse()
	if *tunnelServer == "" {
		flag.Usage()
		return errors.New("-server is required")
	}

	// The token never goes on the command line, where other users of the machine could
	// read it from the process list.
	userToken, err := loadToken(*tokenFile)
	if err != nil {
		return err
	}
	if *tunnelID == "" {
		if *tunnelID, err = defaultTunnelID(); err != nil {
			return err
		}
	}

	level := slog.LevelInfo
	if *debug {
		level = slog.LevelDebug
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	var servers agent.ServerLauncher
	if *vscode {
		dir := *serverDir
		if dir == "" {
			home, err := os.UserHomeDir()
			if err != nil {
				return fmt.Errorf("finding the home directory for -vscode-server-dir: %w", err)
			}
			dir = filepath.Join(home, ".vstunnel", "servers")
		}
		installer, err := agent.NewInstaller(agent.InstallerConfig{
			Dir:           dir,
			DownloadURL:   *serverURL,
			Binary:        *serverBinary,
			AcceptLicense: *acceptLicense,
			Logger:        logger,
		})
		if err != nil {
			return err
		}
		servers = installer
	}

	host, err := agent.New(agent.Config{
		ServerURL: *tunnelServer,
		UserToken: userToken,
		TunnelID:  *tunnelID,
		Name:      *name,
		Ports:     ports,
		Servers:   servers,
		Logger:    logger,
	})
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	logger.Info("tunnel agent starting", "server", *tunnelServer, "tunnel", *tunnelID, "ports", ports, "vscode", *vscode)
	return host.Run(ctx)
}

func loadToken(path string) (string, error) {
	if path == "" {
		if token := strings.TrimSpace(os.Getenv(tokenEnv)); token != "" {
			return token, nil
		}
		return "", errors.New("no user token: pass -token-file or set " + tokenEnv)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("reading the token file: %w", err)
	}
	token := strings.TrimSpace(string(data))
	if token == "" {
		return "", fmt.Errorf("token file %s is empty", path)
	}
	return token, nil
}

var notIDChar = regexp.MustCompile(`[^a-z0-9]+`)

// defaultTunnelID derives a valid tunnel id from the host name, e.g. "Dev-Box.local"
// becomes "dev-box-local".
func defaultTunnelID() (string, error) {
	hostname, err := os.Hostname()
	if err != nil {
		return "", fmt.Errorf("no -tunnel given and the host name is unavailable: %w", err)
	}
	id := strings.Trim(notIDChar.ReplaceAllString(strings.ToLower(hostname), "-"), "-")
	if len(id) > 60 {
		id = strings.Trim(id[:60], "-")
	}
	if len(id) < 3 {
		return "", fmt.Errorf("no -tunnel given and the host name %q is too short to derive one", hostname)
	}
	return id, nil
}
