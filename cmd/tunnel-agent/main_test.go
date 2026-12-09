package main

import (
	"flag"
	"io"
	"testing"
)

func TestCheckCommand(t *testing.T) {
	for _, tc := range []struct {
		args []string
		ok   bool
	}{
		{[]string{"-vscode"}, true},
		{[]string{"-vscode", "--", "sleep", "infinity"}, true},
		{[]string{"-accept-server-license-terms=vscode", "--", "sh", "-c", "exit 0", "--"}, true},
		// A value after a space to a flag that takes none: not a command.
		{[]string{"-accept-server-license-terms", "vscode", "-debug"}, false},
		{[]string{"-vscode", "sleep", "infinity"}, false},
	} {
		fs := flag.NewFlagSet("tunnel-agent", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		fs.Bool("vscode", false, "")
		fs.Bool("debug", false, "")
		var licenses licenseFlag
		fs.Var(&licenses, "accept-server-license-terms", "")
		if err := fs.Parse(tc.args); err != nil {
			t.Fatalf("%q: %v", tc.args, err)
		}
		if err := checkCommand(tc.args, fs.Args()); (err == nil) != tc.ok {
			t.Errorf("checkCommand(%q) = %v, want ok %v", tc.args, err, tc.ok)
		}
	}
}
