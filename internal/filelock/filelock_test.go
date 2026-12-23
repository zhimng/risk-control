package filelock

import (
	"errors"
	"testing"
	"time"
)

func TestAcquireExcludesAndReleases(t *testing.T) {
	dir := t.TempDir()
	release, err := Acquire(dir, "x", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Acquire(dir, "x", 30*time.Millisecond); !errors.Is(err, ErrTimeout) {
		t.Fatalf("second holder: err = %v, want ErrTimeout", err)
	}
	other, err := Acquire(dir, "y", 30*time.Millisecond)
	if err != nil {
		t.Fatalf("unrelated lock: %v", err)
	}
	other()

	go func() {
		time.Sleep(30 * time.Millisecond)
		release()
	}()
	again, err := Acquire(dir, "x", 5*time.Second)
	if err != nil {
		t.Fatalf("after release: %v", err)
	}
	again()
}
