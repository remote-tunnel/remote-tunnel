package agent

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

// Child is a command the agent runs next to the tunnel host, such as the original
// command of a development container whose entrypoint the agent took over. It shares
// the agent's standard streams and environment.
type Child struct {
	cmd  *exec.Cmd
	done chan struct{}
	err  error // the result of Wait, valid once done is closed
}

// StartChild starts command, whose first element is the program.
func StartChild(command []string) (*Child, error) {
	if len(command) == 0 || command[0] == "" {
		return nil, errors.New("agent: no command to run")
	}
	cmd := exec.Command(command[0], command[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("agent: starting %s: %w", command[0], err)
	}
	child := &Child{cmd: cmd, done: make(chan struct{})}
	go func() {
		child.err = cmd.Wait()
		close(child.done)
	}()
	return child, nil
}

// Done is closed when the child has exited.
func (c *Child) Done() <-chan struct{} {
	return c.done
}

// ExitCode returns the child's exit status once it has exited: its exit code, 128 plus
// the signal number if a signal ended it, or 1 if its status is unknown.
func (c *Child) ExitCode() int {
	<-c.done
	var exitErr *exec.ExitError
	switch {
	case c.err == nil:
		return 0
	case errors.As(c.err, &exitErr):
		if status, ok := exitErr.Sys().(syscall.WaitStatus); ok && status.Signaled() {
			return 128 + int(status.Signal())
		}
		if code := exitErr.ExitCode(); code >= 0 {
			return code
		}
	}
	return 1
}

// Stop asks the child to exit with SIGTERM and kills it if it is still running after
// grace. It returns once the child has exited.
func (c *Child) Stop(grace time.Duration) {
	select {
	case <-c.done:
		return
	default:
	}
	if err := c.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		_ = c.cmd.Process.Kill()
	}
	select {
	case <-c.done:
	case <-time.After(grace):
		_ = c.cmd.Process.Kill()
		<-c.done
	}
}

// InstallSelf copies the running executable to dir/name, creating dir if needed. An
// init container uses it to place the agent where the main container can run it, even
// when the agent's own image has no shell or cp.
func InstallSelf(dir, name string) (string, error) {
	self, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("agent: locating the running executable: %w", err)
	}
	src, err := os.Open(self)
	if err != nil {
		return "", fmt.Errorf("agent: opening %s: %w", self, err)
	}
	defer src.Close()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", fmt.Errorf("agent: creating %s: %w", dir, err)
	}
	// Write next to the target and rename, so a reader never sees a partial binary.
	tmp, err := os.CreateTemp(dir, "."+name+".*")
	if err != nil {
		return "", fmt.Errorf("agent: creating a file in %s: %w", dir, err)
	}
	defer os.Remove(tmp.Name())
	if _, err := io.Copy(tmp, src); err != nil {
		tmp.Close()
		return "", fmt.Errorf("agent: copying the executable: %w", err)
	}
	if err := tmp.Chmod(0o755); err != nil {
		tmp.Close()
		return "", fmt.Errorf("agent: making the copy executable: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return "", fmt.Errorf("agent: writing the copy: %w", err)
	}
	target := filepath.Join(dir, name)
	if err := os.Rename(tmp.Name(), target); err != nil {
		return "", fmt.Errorf("agent: installing %s: %w", target, err)
	}
	return target, nil
}
