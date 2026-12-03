//go:build windows

package main

import (
	"os"
	"os/exec"
)

// restartInPlace is currently unreachable on Windows: checkForUpdate always
// reports "no update" for runtime.GOOS != "linux" (see updater.go), since
// the only release asset the updater knows how to fetch is the Linux
// binary. This implementation exists so the package still compiles for
// Windows; it spawns the new binary as a child process and exits (Windows
// has no exec-in-place syscall).
func restartInPlace(exePath string) error {
	cmd := exec.Command(exePath, os.Args[1:]...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return err
	}
	os.Exit(0)
	return nil
}
