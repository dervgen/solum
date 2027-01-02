package lasset

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestExtractTarGzSafely_TrailingDotProtectedAndSymlinkConfinement(t *testing.T) {
	t.Parallel()

	writeTarGz := func(name string, payload []byte) string {
		t.Helper()
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gz)
		if err := tw.WriteHeader(&tar.Header{
			Name:     name,
			Mode:     0o600,
			Size:     int64(len(payload)),
			Typeflag: tar.TypeReg,
		}); err != nil {
			t.Fatalf("write header: %v", err)
		}
		if _, err := tw.Write(payload); err != nil {
			t.Fatalf("write payload: %v", err)
		}
		_ = tw.Close()
		_ = gz.Close()
		p := filepath.Join(t.TempDir(), "test.tar.gz")
		if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
			t.Fatalf("write archive: %v", err)
		}
		return p
	}

	// 1. Windows-style trailing dot/space on protected filename must be rejected.
	dotArchive := writeTarGz("BUILD.bazel.", []byte("evil"))
	_, err := extractTarGzSafely(dotArchive, t.TempDir(), 1024)
	if !errors.Is(err, ErrProtectedFile) {
		t.Fatalf("expected ErrProtectedFile for BUILD.bazel., got %v", err)
	}

	// 2. isProtectedOrMetadataFilename must also match case-insensitively with trailing dots/spaces.
	if !isProtectedOrMetadataFilename("build.bazel ") {
		t.Fatal("expected build.bazel with trailing space to be protected")
	}
	if !isProtectedOrMetadataFilename(".ds_store") {
		t.Fatal("expected .ds_store to be treated as metadata")
	}

	// 3. Pre-existing symlink inside install directory must be blocked by os.OpenRoot.
	outside := t.TempDir()
	installDir := t.TempDir()
	linkPath := filepath.Join(installDir, "sub")
	if err := os.Symlink(outside, linkPath); err != nil {
		t.Skipf("symlink creation unavailable in this environment: %v", err)
	}
	symArchive := writeTarGz("sub/pwned.txt", []byte("evil"))
	if _, err := extractTarGzSafely(symArchive, installDir, 1024); err == nil {
		t.Fatal("expected os.OpenRoot to block write through pre-existing symlink")
	}
	if _, statErr := os.Stat(filepath.Join(outside, "pwned.txt")); statErr == nil {
		t.Fatal("symlink escape wrote file outside install root")
	}
}
