package gateway

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"riskcontrol/internal/model"
)

const (
	verifyTimeout = 15 * time.Second
	verifyPrefix  = "riskctl-verify:"
)

// VerifyShims starts real shells the way terminals and AI tools do and reports which tools do
// not resolve to the shims. It runs the user's startup files, so call it only for a command
// typed in a terminal, never from the app or the daemon: they have Full Disk Access, and the
// startup files would inherit it.
func VerifyShims(opts ShimOptions) ([]model.ShimShellCheck, error) {
	resolved, err := resolveShimOptions(opts, false)
	if err != nil {
		return nil, err
	}
	checks := []model.ShimShellCheck{}
	for _, shell := range []struct{ name, lookup string }{{"zsh", "whence -p"}, {"bash", "type -P"}} {
		bin, err := exec.LookPath(shell.name)
		if err != nil {
			continue
		}
		var script strings.Builder
		for _, tool := range managedToolsList {
			fmt.Fprintf(&script, "echo \"%s%s=$(%s %s)\"; ", verifyPrefix, tool, shell.lookup, tool)
		}
		for _, flag := range []string{"-l", "-li", "-i"} {
			checks = append(checks, verifyShell(bin, shell.name+" "+flag, flag+"c", script.String(), resolved.shimDir))
		}
	}
	return checks, nil
}

func verifyShell(bin, label, flag, script, shimDir string) model.ShimShellCheck {
	check := model.ShimShellCheck{Shell: label, Bypassed: []string{}}
	ctx, cancel := context.WithTimeout(context.Background(), verifyTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, bin, flag, script)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = io.Discard
	// Without a controlling terminal an interactive shell cannot take over the user's.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.WaitDelay = time.Second
	runErr := cmd.Run()

	seen := 0
	for _, line := range strings.Split(out.String(), "\n") {
		_, entry, ok := strings.Cut(line, verifyPrefix)
		if !ok {
			continue
		}
		tool, path, _ := strings.Cut(strings.TrimSpace(entry), "=")
		seen++
		if path != filepath.Join(shimDir, tool) {
			if path == "" {
				path = "-"
			}
			check.Bypassed = append(check.Bypassed, tool+": "+path)
		}
	}
	if seen < len(managedToolsList) {
		check.Error = "shell did not finish"
		if runErr != nil {
			check.Error = runErr.Error()
		}
	}
	check.OK = check.Error == "" && len(check.Bypassed) == 0
	return check
}
