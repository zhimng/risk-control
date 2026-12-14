package sandbox

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"sync"

	"riskcontrol/internal/i18n"
	"riskcontrol/internal/model"
)

const sandboxExecBinary = "/usr/bin/sandbox-exec"

// Streams configures stdin, stdout, and stderr forwarding for RunSandboxed.
type Streams struct {
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
}

type runnerFunc func(ctx context.Context, sbpl string, cmdName string, cmdArgs []string, streams Streams) (int, error)

var (
	sandboxRunnerMu sync.RWMutex
	sandboxRunner   runnerFunc = defaultRunSandboxExec
)

// RunSandboxed generates and validates a Seatbelt SBPL profile from spec and
// protectedPaths, then executes cmdName with cmdArgs under /usr/bin/sandbox-exec.
func RunSandboxed(ctx context.Context, spec model.SandboxProfileSpec, protectedPaths []string, homeDir string, cmdName string, cmdArgs []string, ioStreams Streams) (int, error) {
	sandboxRunnerMu.RLock()
	runner := sandboxRunner
	sandboxRunnerMu.RUnlock()
	return runSandboxedWithRunner(ctx, spec, protectedPaths, homeDir, cmdName, cmdArgs, ioStreams, runner)
}

func runSandboxedWithRunner(ctx context.Context, spec model.SandboxProfileSpec, protectedPaths []string, homeDir string, cmdName string, cmdArgs []string, ioStreams Streams, runner runnerFunc) (int, error) {
	cmdTrimmed := strings.TrimSpace(cmdName)
	if cmdTrimmed == "" {
		return 1, fmt.Errorf("sandboxed command cannot be empty")
	}

	profile, err := GenerateProfile(spec, protectedPaths, homeDir, i18n.LangEN)
	if err != nil {
		return 1, err
	}
	if err := ValidateSBPL(profile.SBPL); err != nil {
		return 1, err
	}
	if runner == nil {
		runner = defaultRunSandboxExec
	}
	if ctx == nil {
		ctx = context.Background()
	}

	return runner(ctx, profile.SBPL, cmdTrimmed, cmdArgs, ioStreams)
}

func defaultRunSandboxExec(ctx context.Context, sbpl string, cmdName string, cmdArgs []string, streams Streams) (int, error) {
	args := make([]string, 0, 4+len(cmdArgs))
	args = append(args, "-p", sbpl, "--", cmdName)
	args = append(args, cmdArgs...)

	cmd := exec.CommandContext(ctx, sandboxExecBinary, args...)
	cmd.Stdin = streams.Stdin
	cmd.Stdout = streams.Stdout
	cmd.Stderr = streams.Stderr

	err := cmd.Run()
	if err == nil {
		return 0, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode(), nil
	}
	return 1, fmt.Errorf("execute %s: %w", sandboxExecBinary, err)
}

func setSandboxRunnerForTest(fn runnerFunc) func() {
	sandboxRunnerMu.Lock()
	prev := sandboxRunner
	if fn == nil {
		sandboxRunner = defaultRunSandboxExec
	} else {
		sandboxRunner = fn
	}
	sandboxRunnerMu.Unlock()
	return func() {
		sandboxRunnerMu.Lock()
		sandboxRunner = prev
		sandboxRunnerMu.Unlock()
	}
}
