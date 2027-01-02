package lasset

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func buildTestTarGz(t *testing.T, entries map[string]string) string {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for name, content := range entries {
		hdr := &tar.Header{
			Name:     name,
			Mode:     0o600,
			Size:     int64(len(content)),
			Typeflag: tar.TypeReg,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("write tar header: %v", err)
		}
		if _, err := tw.Write([]byte(content)); err != nil {
			t.Fatalf("write tar body: %v", err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("close gzip: %v", err)
	}
	archivePath := filepath.Join(t.TempDir(), "test.tar.gz")
	if err := os.WriteFile(archivePath, buf.Bytes(), 0o600); err != nil {
		t.Fatalf("write archive: %v", err)
	}
	return archivePath
}

func TestExtractTarGzRejectsCaseInsensitiveProtectedFiles(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"build.bazel", "Module.Bazel", ".GitIgnore"} {
		archivePath := buildTestTarGz(t, map[string]string{name: "pwned"})
		_, err := extractTarGzSafely(archivePath, t.TempDir(), 1<<20)
		if !errors.Is(err, ErrProtectedFile) {
			t.Fatalf("entry %q: expected ErrProtectedFile, got %v", name, err)
		}
	}
}

func TestFetchBlocksCloudMetadataSSRFByDefault(t *testing.T) {
	t.Parallel()

	repoRoot := t.TempDir()
	manifest := &Manifest{
		Version: "1.0",
		Mirrors: []string{"http://169.254.169.254/latest"},
		Packages: map[string]Package{
			"meta": {
				Archive:    "meta-data.tar.gz",
				InstallDir: "assets/meta",
				SHA256:     "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			},
		},
	}
	_, err := Fetch(context.Background(), manifest, FetchOptions{
		RepoRoot:    repoRoot,
		PackageName: "meta",
	})
	if err == nil {
		t.Fatal("expected metadata SSRF mirror to be blocked by default netguard client")
	}
}
