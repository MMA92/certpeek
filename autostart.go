package main

import (
	"os/exec"
	"runtime"
	"strings"
)

// autostartUnit is the systemd --user unit name installed by install.sh
// (see certpeek.service). Login autostart is only offered on Linux, where
// that systemd --user service is the documented way CertPeek starts
// automatically; other platforms have no equivalent wired up yet.
const autostartUnit = "certpeek"

// autostartSupported reports whether the "start at login" setting can be
// offered at all: Linux with a usable systemctl --user.
func autostartSupported() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	_, err := exec.LookPath("systemctl")
	return err == nil
}

// isAutostartEnabled reports whether the certpeek systemd --user service is
// currently enabled. Any error (service not installed, systemctl missing)
// is treated as "not enabled" rather than surfaced, since the checkbox has
// no better way to show "unknown".
func isAutostartEnabled() bool {
	out, err := exec.Command("systemctl", "--user", "is-enabled", autostartUnit).Output()
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(out)) == "enabled"
}

// setAutostartEnabled enables or disables the certpeek systemd --user
// service. Fails if the service file was never installed (e.g. CertPeek
// was run directly instead of via install.sh) - the error is shown to the
// user so they know to run the installer first.
func setAutostartEnabled(enabled bool) error {
	action := "disable"
	if enabled {
		action = "enable"
	}
	return exec.Command("systemctl", "--user", action, autostartUnit).Run()
}
