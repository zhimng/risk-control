// Package filelock serializes read-modify-write access to state files between processes.
// The app, the CLI, the shims and the sentinel daemon all share one state directory.
package filelock

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// DefaultTimeout is far longer than any holder needs, so reaching it means a stuck process.
const DefaultTimeout = 10 * time.Second

// ClientConfigs guards edits of AI client config files, which both the sandbox wrapper and the
// cleanup manager make.
const ClientConfigs = "client-configs"

const retryInterval = 5 * time.Millisecond

// ErrTimeout is returned when another process keeps the lock for too long.
var ErrTimeout = errors.New("timed out waiting for state lock")

// Acquire takes the exclusive lock <dir>/<name>.lock and returns the function that releases it.
// The kernel drops the lock when its holder exits, so a crash cannot leave it behind. The file
// itself stays: deleting it would let two processes lock different files of the same name.
func Acquire(dir, name string, timeout time.Duration) (release func(), err error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("ensure lock dir: %w", err)
	}
	path := filepath.Join(dir, name+".lock")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock %s: %w", path, err)
	}

	deadline := time.Now().Add(timeout)
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			// Closing the descriptor releases the lock.
			return func() { _ = f.Close() }, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) {
			_ = f.Close()
			return nil, fmt.Errorf("lock %s: %w", path, err)
		}
		if time.Now().After(deadline) {
			_ = f.Close()
			return nil, fmt.Errorf("%w: %s", ErrTimeout, path)
		}
		time.Sleep(retryInterval)
	}
}
