#!/usr/bin/env bash
# CertPeek installer: downloads the latest release binary to ~/.local/bin
# and optionally sets up a systemd --user service to run it in the
# background. Safe to re-run (idempotent downloads, asks before enabling
# the service).
set -euo pipefail

REPO="MMA92/certpeek"
BASE_URL="https://github.com/${REPO}/releases/download/latest"
BIN_DIR="${HOME}/.local/bin"
SERVICE_DIR="${HOME}/.config/systemd/user"

echo "==> Installing CertPeek to ${BIN_DIR}"
mkdir -p "${BIN_DIR}"
curl -fL "${BASE_URL}/certpeek" -o "${BIN_DIR}/certpeek"
chmod +x "${BIN_DIR}/certpeek"
echo "==> certpeek installed."

case "${PATH}" in
  *"${BIN_DIR}"*) ;;
  *) echo "Note: ${BIN_DIR} is not on your PATH. Add it to your shell profile." ;;
esac

# Read from /dev/tty, not stdin: this script is meant to be run via
# `curl ... | bash`, which occupies stdin with the script itself.
read -r -p "Set up the systemd --user background service (auto-start, clipboard watcher)? [y/N] " answer < /dev/tty
case "${answer}" in
  [yY]|[yY][eE][sS])
    echo "==> Installing systemd service"
    mkdir -p "${SERVICE_DIR}"
    curl -fL "${BASE_URL}/certpeek.service" -o "${SERVICE_DIR}/certpeek.service"
    systemctl --user daemon-reload
    systemctl --user enable --now certpeek
    echo "==> Service enabled. Follow logs with: journalctl --user -u certpeek -f"
    ;;
  *)
    echo "==> Skipping service setup. Run 'certpeek' directly to use the GUI."
    ;;
esac

echo "==> Done."
