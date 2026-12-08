// Command fakeserver stands in for a VS Code Server in the agent tests. It accepts the
// command line the agent passes to a real server, listens on the unix socket it is
// given, and for every connection sends "token=<connection token>\n" and then echoes.
//
// It writes its arguments to <socket>.args and its pid to <socket>.pid so tests can
// inspect and stop it. FAKE_SERVER_MODE changes its behavior: "exit" makes it fail at
// once and "hang" makes it never listen. It exits by itself after two minutes so a
// crashed test run leaves nothing behind for long.
package main

import (
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

func main() {
	var socket, tokenFile string
	for _, arg := range os.Args[1:] {
		if value, ok := strings.CutPrefix(arg, "--socket-path="); ok {
			socket = value
		}
		if value, ok := strings.CutPrefix(arg, "--connection-token-file="); ok {
			tokenFile = value
		}
	}
	time.AfterFunc(2*time.Minute, func() { os.Exit(0) })

	switch os.Getenv("FAKE_SERVER_MODE") {
	case "exit":
		fmt.Println("fake server: refusing to start")
		os.Exit(3)
	case "hang":
		select {}
	}
	if socket == "" || tokenFile == "" {
		fmt.Println("fake server: --socket-path and --connection-token-file are required")
		os.Exit(2)
	}
	token, err := os.ReadFile(tokenFile)
	if err != nil {
		fmt.Println("fake server:", err)
		os.Exit(2)
	}
	listener, err := net.Listen("unix", socket)
	if err != nil {
		fmt.Println("fake server:", err)
		os.Exit(2)
	}
	_ = os.WriteFile(socket+".args", []byte(strings.Join(os.Args[1:], "\n")), 0o600)
	_ = os.WriteFile(socket+".pid", []byte(strconv.Itoa(os.Getpid())), 0o600)
	fmt.Println("Extension host agent listening on", socket)

	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		go func() {
			defer conn.Close()
			fmt.Fprintf(conn, "token=%s\n", token)
			_, _ = io.Copy(conn, conn)
		}()
	}
}
