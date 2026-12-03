package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"strings"
)

// version is overwritten at build time via -ldflags "-X main.version=vX.Y.Z"
// (see .github/workflows/certpeek-build.yml). "dev" marks a local/unreleased
// build, for which update checks are skipped so developers aren't nagged.
var version = "dev"

const updateRepo = "MMA92/certpeek"
const updateAssetName = "certpeek-linux-amd64"

// githubAPIBase is a seam for tests; production code never changes it.
var githubAPIBase = "https://api.github.com"

// lockFile holds the single-instance lock acquired in main(). applyUpdate
// closes it before re-exec'ing: syscall.Exec keeps the fd table, so the
// restarted process would otherwise deadlock trying to flock a path it (as
// the old process) still holds.
var lockFile *os.File

type releaseAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

type releaseInfo struct {
	TagName string         `json:"tag_name"`
	Assets  []releaseAsset `json:"assets"`
}

func (r *releaseInfo) assetURL(name string) string {
	for _, a := range r.Assets {
		if a.Name == name {
			return a.BrowserDownloadURL
		}
	}
	return ""
}

// checkForUpdate asks GitHub for the latest release. It returns (nil, nil)
// when already up to date, and only returns an error for genuine failures
// (network, bad JSON) so callers can tell "nothing to show" from "couldn't
// check".
//
// ponytail: tag comparison is a plain string check, not real semver
// ordering - fine as long as releases are tagged in increasing order and
// never republished out of sequence. Swap in a semver compare if that
// assumption ever breaks.
//
// The in-app updater only supports Linux (updateAssetName is a single
// hardcoded Linux binary name). On any other OS this always reports "no
// update" rather than downloading a Linux binary over the running
// executable; Windows users re-run install.ps1 to get the latest release.
func checkForUpdate() (*releaseInfo, error) {
	if version == "dev" || runtime.GOOS != "linux" {
		return nil, nil
	}
	req, err := http.NewRequest(http.MethodGet, githubAPIBase+"/repos/"+updateRepo+"/releases/latest", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("github returned %s", resp.Status)
	}
	var rel releaseInfo
	if err := json.NewDecoder(resp.Body).Decode(&rel); err != nil {
		return nil, err
	}
	if rel.TagName == "" || rel.TagName == version {
		return nil, nil
	}
	return &rel, nil
}

// checksumFor fetches checksums.txt from the release and returns the
// expected sha256 hex digest for assetName.
func checksumFor(rel *releaseInfo, assetName string) (string, error) {
	url := rel.assetURL("checksums.txt")
	if url == "" {
		return "", fmt.Errorf("release is missing checksums.txt")
	}
	resp, err := http.Get(url)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	return parseChecksum(string(body), assetName)
}

// parseChecksum finds assetName in a `sha256sum`-style checksums file
// (lines of "<hex>  <filename>"). Split out from checksumFor so it can be
// unit-tested without a network round trip.
func parseChecksum(checksumsTxt, assetName string) (string, error) {
	for _, line := range strings.Split(checksumsTxt, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[1] == assetName {
			return fields[0], nil
		}
	}
	return "", fmt.Errorf("no checksum entry for %s", assetName)
}

// downloadAndVerify downloads the release's Linux binary and checks it
// against checksums.txt. Returns the verified binary bytes.
func downloadAndVerify(rel *releaseInfo) ([]byte, error) {
	binURL := rel.assetURL(updateAssetName)
	if binURL == "" {
		return nil, fmt.Errorf("release is missing %s", updateAssetName)
	}
	wantSum, err := checksumFor(rel, updateAssetName)
	if err != nil {
		return nil, err
	}
	resp, err := http.Get(binURL)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	got := sha256.Sum256(data)
	if hex.EncodeToString(got[:]) != wantSum {
		return nil, fmt.Errorf("checksum mismatch - aborting update")
	}
	return data, nil
}

// applyUpdate downloads and verifies the given release, atomically replaces
// the running executable with it, and re-execs in place. On success it
// never returns; the process image becomes the new binary.
func applyUpdate(rel *releaseInfo) error {
	data, err := downloadAndVerify(rel)
	if err != nil {
		return err
	}

	exePath, err := os.Executable()
	if err != nil {
		return err
	}
	tmpPath := exePath + ".new"
	if err := os.WriteFile(tmpPath, data, 0o755); err != nil {
		return err
	}
	// Rename is atomic and safely replaces a running binary (same trick
	// install.sh uses): writing directly over it fails with "Text file busy".
	if err := os.Rename(tmpPath, exePath); err != nil {
		return err
	}

	if lockFile != nil {
		lockFile.Close()
	}
	return restartInPlace(exePath)
}
