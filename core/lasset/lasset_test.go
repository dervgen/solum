package lasset_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/dervgen/solum/core/lasset"
)

type testTarEntry struct {
	name     string
	body     string
	linkname string
	typeflag byte
}

func buildTestTarGz(t *testing.T, entries []testTarEntry) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for _, e := range entries {
		tf := e.typeflag
		if tf == 0 {
			tf = tar.TypeReg
		}
		hdr := &tar.Header{
			Name:     e.name,
			Typeflag: tf,
			Mode:     0o644,
			Size:     int64(len(e.body)),
			Linkname: e.linkname,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("write header %s: %v", e.name, err)
		}
		if tf == tar.TypeReg {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatalf("write body %s: %v", e.name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("close gzip: %v", err)
	}
	sum := sha256.Sum256(buf.Bytes())
	return buf.Bytes(), hex.EncodeToString(sum[:])
}

func TestTierAllowlistAndSelectPackages(t *testing.T) {
	t.Parallel()
	m := &lasset.Manifest{
		Version: "1.0.0",
		Mirrors: []string{"https://assets.example.com/packs"},
		Packages: map[string]lasset.Package{
			"p-lasset": {Version: "1.0.0", Tier: "lasset", Archive: "a.tar.gz", SHA256: "0000000000000000000000000000000000000000000000000000000000000000", InstallDir: "assets/a"},
			"p-aaa":    {Version: "1.0.0", Tier: "aaa", Archive: "b.tar.gz", SHA256: "0000000000000000000000000000000000000000000000000000000000000000", InstallDir: "assets/b"},
			"p-eval":   {Version: "1.0.0", Tier: "cinema_eval", LicenseScope: "eval_non_commercial", Archive: "c.tar.gz", SHA256: "0000000000000000000000000000000000000000000000000000000000000000", InstallDir: "assets/c"},
			"p-pend":   {Version: "1.0.0", Tier: "lasset", Status: "pending", Fallback: "procedural", InstallDir: "assets/d"},
		},
	}
	if errs := lasset.ValidateManifest(m); len(errs) != 0 {
		t.Fatalf("unexpected manifest validation errors: %v", errs)
	}
	gotDefault := lasset.SelectPackages(m, "lasset", false)
	if len(gotDefault) != 1 || gotDefault[0] != "p-lasset" {
		t.Fatalf("default lasset selection = %v, want [p-lasset]", gotDefault)
	}
	gotAllNoEval := lasset.SelectPackages(m, "all", false)
	if len(gotAllNoEval) != 2 {
		t.Fatalf("all without eval = %v, want 2 packages", gotAllNoEval)
	}
	gotWithEval := lasset.SelectPackages(m, "all", true)
	if len(gotWithEval) != 3 {
		t.Fatalf("all with eval = %v, want 3 packages", gotWithEval)
	}

	// NEG-381-02: cinema_eval with permissive license must fail validation.
	bad := *m
	bad.Packages = map[string]lasset.Package{
		"bad-eval": {Version: "1.0.0", Tier: "cinema_eval", LicenseScope: "permissive", Archive: "x.tar.gz", SHA256: "0000000000000000000000000000000000000000000000000000000000000000", InstallDir: "assets/x"},
	}
	if errs := lasset.ValidateManifest(&bad); len(errs) == 0 {
		t.Fatal("expected validation failure for cinema_eval with permissive license_scope")
	}
}

func TestPackFetchVerifyAndMirrorFallback(t *testing.T) {
	t.Parallel()
	srcRoot := t.TempDir()
	pkgDir := filepath.Join(srcRoot, "assets", "demo")
	if err := os.MkdirAll(filepath.Join(pkgDir, "textures"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "MANIFEST.json"), []byte(`{"ok":true}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "textures", "albedo.txt"), []byte("pixel-data"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Protected build file inside install_dir must be excluded from packed archive.
	if err := os.WriteFile(filepath.Join(pkgDir, "BUILD.bazel"), []byte("# protected\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	manifest := &lasset.Manifest{
		Version: "1.0.0",
		Mirrors: []string{"${CUSTOM_MIRROR}", "https://unused.example/mirror"},
		Packages: map[string]lasset.Package{
			"demo": {
				Version:    "1.0.0",
				Tier:       "lasset",
				Archive:    "demo_assets.tar.gz",
				InstallDir: "assets/demo",
				VitalFile:  "MANIFEST.json",
			},
		},
	}

	packRes, err := lasset.Pack(manifest, lasset.PackOptions{
		RepoRoot:       srcRoot,
		PackageName:    "demo",
		UpdateManifest: true,
	})
	if err != nil {
		t.Fatalf("Pack: %v", err)
	}
	if packRes.FileCount != 2 {
		t.Fatalf("FileCount = %d, want 2 (BUILD.bazel must be excluded)", packRes.FileCount)
	}

	archiveBytes, err := os.ReadFile(packRes.ArchivePath)
	if err != nil {
		t.Fatal(err)
	}

	// Mirror 1 fails 503; mirror 2 serves valid archive.
	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "mirror unavailable", http.StatusServiceUnavailable)
	}))
	defer failSrv.Close()

	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/demo_assets.tar.gz" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(archiveBytes)
	}))
	defer okSrv.Close()

	loaded, err := lasset.LoadManifest(filepath.Join(srcRoot, lasset.DefaultManifestRelPath))
	if err != nil {
		t.Fatalf("LoadManifest: %v", err)
	}
	loaded.Mirrors = []string{"${FAIL_MIRROR}", okSrv.URL}

	dstRoot := t.TempDir()
	res, err := lasset.Fetch(context.Background(), loaded, lasset.FetchOptions{
		HTTPClient:  okSrv.Client(),
		RepoRoot:    dstRoot,
		PackageName: "demo",
		EnvLookup: func(k string) string {
			if k == "FAIL_MIRROR" {
				return failSrv.URL
			}
			return ""
		},
	})
	if err != nil {
		t.Fatalf("Fetch with fallback: %v", err)
	}
	if res.Skipped || res.MirrorUsed != okSrv.URL || res.FilesCount != 2 {
		t.Fatalf("unexpected FetchResult: %+v", res)
	}
	if err := lasset.Verify(dstRoot, loaded, "demo"); err != nil {
		t.Fatalf("Verify after fetch: %v", err)
	}

	// Second fetch without Force must skip idempotently.
	res2, err := lasset.Fetch(context.Background(), loaded, lasset.FetchOptions{
		RepoRoot:    dstRoot,
		PackageName: "demo",
	})
	if err != nil || !res2.Skipped {
		t.Fatalf("expected idempotent skip, got res=%+v err=%v", res2, err)
	}
}

func TestNEG38102_SecurityGuards(t *testing.T) {
	t.Parallel()

	t.Run("rejects_protected_build_file_overwrite", func(t *testing.T) {
		t.Parallel()
		for _, badName := range []string{"BUILD.bazel", "sub/MODULE.bazel", "WORKSPACE"} {
			data, sum := buildTestTarGz(t, []testTarEntry{{name: badName, body: "pwned"}})
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write(data)
			}))
			m := &lasset.Manifest{
				Version: "1.0.0",
				Mirrors: []string{srv.URL},
				Packages: map[string]lasset.Package{
					"evil": {Version: "1.0.0", Archive: "evil.tar.gz", SHA256: sum, InstallDir: "assets/evil"},
				},
			}
			_, err := lasset.Fetch(context.Background(), m, lasset.FetchOptions{
				HTTPClient:  srv.Client(),
				RepoRoot:    t.TempDir(),
				PackageName: "evil",
			})
			srv.Close()
			if !errors.Is(err, lasset.ErrProtectedFile) {
				t.Fatalf("entry %q: got err=%v, want ErrProtectedFile", badName, err)
			}
		}
	})

	t.Run("rejects_path_traversal_and_symlink_escape", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name     string
			typeflag byte
			linkname string
		}{
			{name: "../escape.txt", typeflag: tar.TypeReg},
			{name: "/etc/passwd", typeflag: tar.TypeReg},
			{name: "link", typeflag: tar.TypeSymlink, linkname: "/etc/passwd"},
		}
		for _, tc := range cases {
			data, sum := buildTestTarGz(t, []testTarEntry{{name: tc.name, body: "x", typeflag: tc.typeflag, linkname: tc.linkname}})
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write(data)
			}))
			m := &lasset.Manifest{
				Version: "1.0.0",
				Mirrors: []string{srv.URL},
				Packages: map[string]lasset.Package{
					"evil": {Version: "1.0.0", Archive: "evil.tar.gz", SHA256: sum, InstallDir: "assets/evil"},
				},
			}
			_, err := lasset.Fetch(context.Background(), m, lasset.FetchOptions{
				HTTPClient:  srv.Client(),
				RepoRoot:    t.TempDir(),
				PackageName: "evil",
			})
			srv.Close()
			if !errors.Is(err, lasset.ErrUnsafeArchivePath) {
				t.Fatalf("entry %q: got err=%v, want ErrUnsafeArchivePath", tc.name, err)
			}
		}
	})

	t.Run("rejects_sha256_mismatch", func(t *testing.T) {
		t.Parallel()
		data, _ := buildTestTarGz(t, []testTarEntry{{name: "ok.txt", body: "tampered"}})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(data)
		}))
		defer srv.Close()
		m := &lasset.Manifest{
			Version: "1.0.0",
			Mirrors: []string{srv.URL},
			Packages: map[string]lasset.Package{
				"tampered": {
					Version:    "1.0.0",
					Archive:    "tampered.tar.gz",
					SHA256:     "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
					InstallDir: "assets/tampered",
				},
			},
		}
		_, err := lasset.Fetch(context.Background(), m, lasset.FetchOptions{
			HTTPClient:  srv.Client(),
			RepoRoot:    t.TempDir(),
			PackageName: "tampered",
		})
		if !errors.Is(err, lasset.ErrChecksumMismatch) {
			t.Fatalf("got err=%v, want ErrChecksumMismatch", err)
		}
	})
}
