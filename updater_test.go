package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestParseChecksum(t *testing.T) {
	txt := "abc123  certpeek-linux-amd64\ndef456  certpeek-linux-amd64.tar.gz\n"
	got, err := parseChecksum(txt, "certpeek-linux-amd64")
	if err != nil || got != "abc123" {
		t.Fatalf("got %q, %v; want abc123, nil", got, err)
	}
	if _, err := parseChecksum(txt, "missing-file"); err == nil {
		t.Fatal("expected error for missing entry, got nil")
	}
}

func TestCheckForUpdateSkipsDevBuilds(t *testing.T) {
	old := version
	version = "dev"
	defer func() { version = old }()

	rel, err := checkForUpdate()
	if rel != nil || err != nil {
		t.Fatalf("dev build should skip the check, got rel=%v err=%v", rel, err)
	}
}

// mockReleaseServer serves /repos/.../releases/latest plus the binary and
// checksums.txt assets it points to, so checkForUpdate/downloadAndVerify
// can be exercised without touching the real network.
func mockReleaseServer(t *testing.T, binary []byte, checksumLine string) *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/certpeek-linux-amd64", func(w http.ResponseWriter, r *http.Request) {
		w.Write(binary)
	})
	mux.HandleFunc("/checksums.txt", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(checksumLine))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	mux.HandleFunc("/repos/"+updateRepo+"/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		rel := releaseInfo{
			TagName: "v9.9.9",
			Assets: []releaseAsset{
				{Name: "certpeek-linux-amd64", BrowserDownloadURL: srv.URL + "/certpeek-linux-amd64"},
				{Name: "checksums.txt", BrowserDownloadURL: srv.URL + "/checksums.txt"},
			},
		}
		json.NewEncoder(w).Encode(rel)
	})
	return srv
}

func TestCheckForUpdateFindsNewerRelease(t *testing.T) {
	oldVersion, oldBase := version, githubAPIBase
	version = "v1.0.0"
	defer func() { version, githubAPIBase = oldVersion, oldBase }()

	srv := mockReleaseServer(t, []byte("binary-contents"), "x  certpeek-linux-amd64")
	githubAPIBase = srv.URL

	rel, err := checkForUpdate()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if rel == nil || rel.TagName != "v9.9.9" {
		t.Fatalf("expected update to v9.9.9, got %v", rel)
	}
}

func TestDownloadAndVerifyAcceptsMatchingChecksum(t *testing.T) {
	binary := []byte("the-real-binary")
	sum := sha256.Sum256(binary)
	srv := mockReleaseServer(t, binary, hex.EncodeToString(sum[:])+"  certpeek-linux-amd64")

	rel := &releaseInfo{Assets: []releaseAsset{
		{Name: "certpeek-linux-amd64", BrowserDownloadURL: srv.URL + "/certpeek-linux-amd64"},
		{Name: "checksums.txt", BrowserDownloadURL: srv.URL + "/checksums.txt"},
	}}

	data, err := downloadAndVerify(rel)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if string(data) != string(binary) {
		t.Fatalf("got %q, want %q", data, binary)
	}
}

func TestDownloadAndVerifyRejectsMismatchedChecksum(t *testing.T) {
	srv := mockReleaseServer(t, []byte("the-real-binary"), "0000000000000000000000000000000000000000000000000000000000000000  certpeek-linux-amd64")

	rel := &releaseInfo{Assets: []releaseAsset{
		{Name: "certpeek-linux-amd64", BrowserDownloadURL: srv.URL + "/certpeek-linux-amd64"},
		{Name: "checksums.txt", BrowserDownloadURL: srv.URL + "/checksums.txt"},
	}}

	if _, err := downloadAndVerify(rel); err == nil {
		t.Fatal("expected checksum mismatch error, got nil")
	}
}
