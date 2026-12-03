//go:build !windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// acquireSingleInstanceLock takes an exclusive, non-blocking flock on a
// well-known lock file so only one CertPeek process (GUI or service) runs
// at a time. The returned file must be kept open for the process lifetime;
// the OS releases the lock automatically on exit.
func acquireSingleInstanceLock() (*os.File, error) {
	path := filepath.Join(os.TempDir(), "certpeek.lock")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("another CertPeek instance is already running")
	}
	return f, nil
}
