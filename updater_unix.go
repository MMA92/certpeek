//go:build !windows

package main

import (
	"os"
	"syscall"
)

// restartInPlace replaces the current process image with exePath, keeping
// the same PID. syscall.Exec never returns on success.
func restartInPlace(exePath string) error {
	return syscall.Exec(exePath, os.Args, os.Environ())
}
