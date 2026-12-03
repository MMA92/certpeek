//go:build windows

package main

import (
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// acquireSingleInstanceLock takes an exclusive, non-blocking lock on a
// well-known lock file so only one CertPeek process runs at a time. The
// returned file must be kept open for the process lifetime; Windows
// releases the lock automatically on exit.
func acquireSingleInstanceLock() (*os.File, error) {
	path := filepath.Join(os.TempDir(), "certpeek.lock")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return nil, err
	}
	overlapped := new(windows.Overlapped)
	err = windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, overlapped)
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("another CertPeek instance is already running")
	}
	return f, nil
}
