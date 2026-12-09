// Command tunnel-agent runs a tunnel host: it connects out to a tunnel server and
// exposes local TCP ports to the clients of its tunnel.
//
// It only makes outbound connections, so it works behind NAT and inside a Kubernetes
// pod. An HTTP proxy is picked up from the usual HTTPS_PROXY / NO_PROXY variables.
//
// Usage:
//
//	tunnel-agent [flags] [-- command [args...]]
//	tunnel-agent install DIR
//
// A command after "--" runs next to the host, sharing the agent's standard streams; the
// agent stops when it exits and exits with its status. This lets the agent take over a
// container's entrypoint without replacing the container's own process. "install"
// copies the agent to DIR/tunnel-agent, for an init container to hand it to the
// container it serves.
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
	"time"

	"github.com/remote-tunnel/remote-tunnel/internal/agent"
)

// tokenEnv holds the user token when no -token-file is given.
const tokenEnv = "VSTUNNEL_TOKEN"

// defaultServerURL is where VSCodium publishes its server builds. Since VSCodium 1.99 a
// release is named by the editor version immediately followed by product.json's release
// number, both of which the editor extension sends.
const defaultServerURL = "https://github.com/VSCodium/vscodium/releases/download/${version}${release}/vscodium-reh-${os}-${arch}-${version}${release}.tar.gz"

// childStopGrace is how long the command after "--" gets to exit after SIGTERM.
const childStopGrace = 10 * time.Second

func main() {
	if len(os.Args) > 1 && os.Args[1] == "install" {
		if len(os.Args) != 3 {
			fmt.Fprintln(os.Stderr, "usage: tunnel-agent install DIR")
			os.Exit(2)
		}
		target, err := agent.InstallSelf(os.Args[2], "tunnel-agent")
		if err != nil {
			fmt.Fprintln(os.Stderr, "tunnel-agent:", err)
			os.Exit(1)
		}
		fmt.Println("installed", target)
		return
	}
	code, err := run()
	if err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(os.Stderr, "tunnel-agent:", err)
		os.Exit(1)
	}
	os.Exit(code)
}

// run runs the agent. The exit code is the child's when a command after "--" ended it.
func run() (int, error) {
	var ports []int
	var (
		tunnelServer = flag.String("server", "", "base URL of the tunnel server, e.g. https://tunnel.example.com (required)")
		tunnelID     = flag.String("tunnel", "", "tunnel id; defaults to a name derived from the host name")
		name         = flag.String("name", "", "display name of the tunnel")
		tokenFile    = flag.String("token-file", "", "file with the bearer token, read again before every request so a rotated token is picked up (e.g. a projected ServiceAccount token); defaults to the "+tokenEnv+" environment variable")
		managed      = flag.Bool("managed", false, "the tunnel is defined elsewhere, e.g. by a Tunnel resource: do not create or change it, and expose the ports it lists")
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
	flag.Usage = func() {
		out := flag.CommandLine.Output()
		fmt.Fprintln(out, "usage: tunnel-agent [flags] [-- command [args...]]")
		fmt.Fprintln(out, "       tunnel-agent install DIR")
		flag.PrintDefaults()
	}
	flag.Parse()
	if *tunnelServer == "" {
		flag.Usage()
		return 0, errors.New("-server is required")
	}

	// The token never goes on the command line, where other users of the machine could
	// read it from the process list.
	userToken, err := tokenFromEnvironment(*tokenFile)
	if err != nil {
		return 0, err
	}
	if *tunnelID == "" {
		if *tunnelID, err = defaultTunnelID(); err != nil {
			return 0, err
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
				return 0, fmt.Errorf("finding the home directory for -vscode-server-dir: %w", err)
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
			return 0, err
		}
		servers = installer
	}

	host, err := agent.New(agent.Config{
		ServerURL: *tunnelServer,
		UserToken: userToken,
		TokenFile: *tokenFile,
		Managed:   *managed,
		TunnelID:  *tunnelID,
		Name:      *name,
		Ports:     ports,
		Servers:   servers,
		Logger:    logger,
	})
	if err != nil {
		return 0, err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	logger.Info("tunnel agent starting", "server", *tunnelServer, "tunnel", *tunnelID, "ports", ports, "vscode", *vscode)
	if flag.NArg() == 0 {
		return 0, host.Run(ctx)
	}

	child, err := agent.StartChild(flag.Args())
	if err != nil {
		return 0, err
	}
	logger.Info("started the command", "command", flag.Args())
	hostCtx, stopHost := context.WithCancel(ctx)
	defer stopHost()
	go func() {
		<-child.Done()
		stopHost()
	}()
	runErr := host.Run(hostCtx)
	select {
	case <-child.Done():
		// The command ended the agent; report its status as the container's.
		code := child.ExitCode()
		logger.Info("the command exited", "code", code)
		return code, nil
	default:
	}
	// The agent stops first, on a signal or a fatal error: stop the command too.
	child.Stop(childStopGrace)
	return 0, runErr
}

// tokenFromEnvironment returns the token from the environment when no token file is
// given. A token file is left to the agent, which reads it before every request.
func tokenFromEnvironment(tokenFile string) (string, error) {
	if tokenFile != "" {
		if _, err := os.Stat(tokenFile); err != nil {
			return "", fmt.Errorf("the token file: %w", err)
		}
		return "", nil
	}
	if token := strings.TrimSpace(os.Getenv(tokenEnv)); token != "" {
		return token, nil
	}
	return "", errors.New("no token: pass -token-file or set " + tokenEnv)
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
