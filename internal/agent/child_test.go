//go:build unix

package agent

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestChildExitCode(t *testing.T) {
	for _, tc := range []struct {
		script string
		want   int
	}{
		{"exit 0", 0},
		{"exit 3", 3},
		{"kill -TERM $$", 128 + 15},
	} {
		child, err := StartChild([]string{"sh", "-c", tc.script})
		if err != nil {
			t.Fatal(err)
		}
		select {
		case <-child.Done():
		case <-time.After(5 * time.Second):
			t.Fatalf("%q did not exit", tc.script)
		}
		if got := child.ExitCode(); got != tc.want {
			t.Errorf("%q: exit code %d, want %d", tc.script, got, tc.want)
		}
	}
	if _, err := StartChild(nil); err == nil {
		t.Error("StartChild must refuse an empty command")
	}
	if _, err := StartChild([]string{"/no/such/program"}); err == nil {
		t.Error("StartChild must report a program that cannot start")
	}
}

func TestChildStop(t *testing.T) {
	// A command that exits on SIGTERM.
	child, err := StartChild([]string{"sleep", "30"})
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	child.Stop(5 * time.Second)
	if elapsed := time.Since(started); elapsed > 3*time.Second {
		t.Errorf("Stop took %s for a command that exits on SIGTERM", elapsed)
	}
	if got := child.ExitCode(); got != 128+15 {
		t.Errorf("exit code after SIGTERM = %d", got)
	}
	child.Stop(time.Second) // stopping an exited child is a no-op

	// A command that ignores SIGTERM is killed after the grace period.
	stubborn, err := StartChild([]string{"sh", "-c", `trap "" TERM; while :; do sleep 1; done`})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond) // let the shell install the trap
	stubborn.Stop(200 * time.Millisecond)
	if got := stubborn.ExitCode(); got != 128+9 {
		t.Errorf("exit code after the grace period = %d, want SIGKILL", got)
	}
}

func TestInstallSelf(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "bin")
	target, err := InstallSelf(dir, "tunnel-agent")
	if err != nil {
		t.Fatal(err)
	}
	if target != filepath.Join(dir, "tunnel-agent") {
		t.Errorf("installed at %s", target)
	}
	self, _ := os.Executable()
	want, _ := os.ReadFile(self)
	got, err := os.ReadFile(target)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("the copy differs from the executable (%v)", err)
	}
	if info, _ := os.Stat(target); info.Mode().Perm()&0o111 == 0 {
		t.Errorf("the copy is not executable: %s", info.Mode())
	}
	// Installing again replaces the file and leaves no temporary files behind.
	if _, err := InstallSelf(dir, "tunnel-agent"); err != nil {
		t.Fatal(err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Errorf("files in the directory: %v", entries)
	}
}
