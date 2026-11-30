#!/usr/bin/env bash
# CertPeek installer: downloads the latest release binary to ~/.local/bin
# and optionally sets up a systemd --user service to run it in the
# background. Safe to re-run (idempotent downloads, asks before enabling
# the service).
set -euo pipefail

REPO="MMA92/certpeek"
LATEST_URL="https://github.com/${REPO}/releases/latest/download/certpeek-linux-amd64"
SERVICE_URL="https://raw.githubusercontent.com/${REPO}/main/certpeek.service"
BIN_DIR="${HOME}/.local/bin"
SERVICE_DIR="${HOME}/.config/systemd/user"

echo "==> Installing CertPeek to ${BIN_DIR}"
mkdir -p "${BIN_DIR}"
# Download to a temp file first: writing directly onto a running binary
# fails with "Text file busy". mv is atomic and replaces it safely.
curl -fL "${LATEST_URL}" -o "${BIN_DIR}/certpeek.new"
chmod +x "${BIN_DIR}/certpeek.new"
mv "${BIN_DIR}/certpeek.new" "${BIN_DIR}/certpeek"
echo "==> certpeek installed."

case "${PATH}" in
  *"${BIN_DIR}"*) ;;
  *) echo "Note: ${BIN_DIR} is not on your PATH. Add it to your shell profile." ;;
esac

# Read from /dev/tty, not stdin: this script is meant to be run via
# `curl ... | bash`, which occupies stdin with the script itself.
read -r -p "Set up the systemd --user service to auto-start the CertPeek GUI (tray icon) at login? [y/N] " answer < /dev/tty
case "${answer}" in
  [yY]|[yY][eE][sS])
    echo "==> Installing systemd service"
    mkdir -p "${SERVICE_DIR}"
    curl -fL "${SERVICE_URL}" -o "${SERVICE_DIR}/certpeek.service"
    systemctl --user daemon-reload
    systemctl --user enable certpeek
    # restart (not enable --now): if an older version of the service was
    # already running, --now is a no-op and keeps the stale instance alive.
    systemctl --user restart certpeek
    echo "==> Service enabled. Follow logs with: journalctl --user -u certpeek -f"
    ;;
  *)
    echo "==> Skipping service setup. Run 'certpeek' directly to use the GUI."
    ;;
esac

echo "==> Done."
