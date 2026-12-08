//go:build !unix

package agent

import "os/exec"

// detach is a no-op where sessions do not exist. NewInstaller refuses to run there.
func detach(*exec.Cmd) {}
