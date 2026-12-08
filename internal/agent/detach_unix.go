//go:build unix

package agent

import (
	"os/exec"
	"syscall"
)

// detach puts the command in its own session, so it keeps running when the agent exits
// and is not hit by signals sent to the agent's terminal.
func detach(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}
