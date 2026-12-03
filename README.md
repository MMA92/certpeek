# CertPeek

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

CertPeek is a small Go desktop app that watches your clipboard for PEM-encoded X.509 certificates and displays certificate details in a GUI.

**Linux:**

```bash
curl -fsSL https://raw.githubusercontent.com/MMA92/certpeek/main/install.sh | bash
```

**Windows (PowerShell):**

```powershell
irm https://raw.githubusercontent.com/MMA92/certpeek/main/install.ps1 | iex
```

![CertPeek overview](docs/screenshot-overview.png)

## Features

- Clipboard monitoring
- PEM certificate detection
- X.509 certificate analysis
- Tray icon support
- Optional auto-open behavior
- Custom app icon

## Requirements

- Go 1.27+
- Fyne GUI toolkit
- Linux desktop environment with tray/notification support, or Windows 10/11

## Usage

### Desktop App (GUI)

```bash
go run .
```

Copy a PEM certificate to the clipboard and CertPeek will detect it automatically.

### One-line Install

**Linux** (`install.sh`): downloads the latest release binary to
`~/.local/bin/` and asks whether to set up a systemd `--user` service that
auto-starts the GUI (with tray icon) at login.

Follow the service logs with:

```bash
journalctl --user -u certpeek -f
```

**Windows** (`install.ps1`): downloads the latest `certpeek-windows-amd64.exe`
to `%LOCALAPPDATA%\CertPeek\certpeek.exe` and adds that folder to your user
`PATH`. No installer, no admin rights needed - it's a standalone binary, just
run `certpeek` from a new terminal afterwards (or double-click the .exe).

Note: the in-app auto-updater currently only checks/installs on Linux. On
Windows, re-run the `install.ps1` command above to get the latest release.

## License

Licensed under the [MIT License](LICENSE).