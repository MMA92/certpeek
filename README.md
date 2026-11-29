# CertPeek

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

CertPeek is a small Go desktop app that watches your clipboard for PEM-encoded X.509 certificates and displays certificate details in a GUI.

![CertPeek overview](docs/screenshot-overview.png)

## Features

- Clipboard monitoring
- PEM certificate detection
- X.509 certificate analysis
- Tray icon support
- Optional auto-open behavior
- Custom app icon

## Requirements

- Go 1.26+
- Fyne GUI toolkit
- Linux desktop environment with tray/notification support

## Usage

### Desktop App (GUI)

```bash
go run .
```

Copy a PEM certificate to the clipboard and CertPeek will detect it automatically.

### One-line Install

Downloads the latest release binary to `~/.local/bin/` and asks whether to
set up a systemd `--user` background service (auto-start, clipboard watcher
logging to `journalctl`):

```bash
curl -fsSL https://raw.githubusercontent.com/MMA92/certpeek/main/install.sh | bash
```

Follow the background service logs with:

```bash
journalctl --user -u certpeek -f
```

## License

Licensed under the [MIT License](LICENSE).