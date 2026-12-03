# CertPeek installer for Windows: downloads the latest release .exe to
# %LOCALAPPDATA%\CertPeek and adds that folder to the user PATH. Safe to
# re-run (idempotent download, skips the PATH edit if already present).
$ErrorActionPreference = "Stop"

$repo = "MMA92/certpeek"
$url = "https://github.com/$repo/releases/latest/download/certpeek-windows-amd64.exe"
$dir = "$env:LOCALAPPDATA\CertPeek"
$dest = Join-Path $dir "certpeek.exe"

Write-Host "==> Installing CertPeek to $dest"
New-Item -ItemType Directory -Force -Path $dir | Out-Null
# Download to a temp file first: writing directly onto a running binary
# fails with "file in use". Move is atomic and replaces it safely.
Invoke-WebRequest -Uri $url -OutFile "$dest.new"
Move-Item -Force "$dest.new" $dest
Write-Host "==> certpeek.exe installed."

$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($userPath -notlike "*$dir*") {
    [Environment]::SetEnvironmentVariable("Path", "$userPath;$dir", "User")
    Write-Host "==> Added $dir to your user PATH. Open a new terminal to pick it up."
}

Write-Host "==> Done. Run 'certpeek' from a new terminal, or double-click $dest."
