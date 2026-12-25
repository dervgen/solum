package vfs

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestParseGDriveURIAndParentURI(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name        string
		uri         string
		wantAlias   string
		wantRoot    string
		wantParent  string
		wantBase    string
		wantErrKind error
	}{
		{
			name:       "legacy default account",
			uri:        "gdrive://dervgen/work/ryan/seg_0001.mp4",
			wantAlias:  "",
			wantRoot:   "dervgen/work/ryan/seg_0001.mp4",
			wantParent: "gdrive://dervgen/work/ryan",
			wantBase:   "seg_0001.mp4",
		},
		{
			name:       "canonical @alias syntax",
			uri:        "gdrive://@archive_a/dervgen/work/proj1/seg_0001.mp4",
			wantAlias:  "archive_a",
			wantRoot:   "dervgen/work/proj1/seg_0001.mp4",
			wantParent: "gdrive://@archive_a/dervgen/work/proj1",
			wantBase:   "seg_0001.mp4",
		},
		{
			name:       "alternate alias@root syntax canonicalizes ParentURI",
			uri:        "gdrive://models_ro@dervgen/data/models/wan21.safetensors",
			wantAlias:  "models_ro",
			wantRoot:   "dervgen/data/models/wan21.safetensors",
			wantParent: "gdrive://@models_ro/dervgen/data/models",
			wantBase:   "wan21.safetensors",
		},
		{
			name:        "NEG-162-02 reject embedded password",
			uri:         "gdrive://archive_a:supersecret@dervgen/work/seg.mp4",
			wantErrKind: ErrInvalidPath,
		},
		{
			name:        "NEG-162-02 reject empty password colon",
			uri:         "gdrive://:secret@archive_a/dervgen/work/seg.mp4",
			wantErrKind: ErrInvalidPath,
		},
		{
			name:        "reject traversal segment",
			uri:         "gdrive://@archive_a/dervgen/../secret/file.exr",
			wantErrKind: ErrInvalidPath,
		},
		{
			name:        "reject invalid alias characters",
			uri:         "gdrive://@bad.alias/dervgen/work/a.exr",
			wantErrKind: ErrInvalidPath,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			alias, root, err := ParseGDriveURI(tc.uri)
			if tc.wantErrKind != nil {
				if !errors.Is(err, tc.wantErrKind) {
					t.Fatalf("ParseGDriveURI(%q) err=%v, want %v", tc.uri, err, tc.wantErrKind)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseGDriveURI(%q) unexpected err: %v", tc.uri, err)
			}
			if alias != tc.wantAlias || root != tc.wantRoot {
				t.Fatalf("ParseGDriveURI(%q) = (%q, %q), want (%q, %q)", tc.uri, alias, root, tc.wantAlias, tc.wantRoot)
			}

			parent, base, pErr := ParentURI(tc.uri)
			if pErr != nil {
				t.Fatalf("ParentURI(%q) unexpected err: %v", tc.uri, pErr)
			}
			if parent != tc.wantParent || base != tc.wantBase {
				t.Fatalf("ParentURI(%q) = (%q, %q), want (%q, %q)", tc.uri, parent, base, tc.wantParent, tc.wantBase)
			}
		})
	}

	// Verify ParentURI preserves s3:// and file:// schemes cleanly.
	pS3, bS3, err := ParentURI("s3://my-bucket/projects/p1/seg_0000.mp4")
	if err != nil || pS3 != "s3://my-bucket/projects/p1" || bS3 != "seg_0000.mp4" {
		t.Fatalf("ParentURI s3 got (%q, %q, %v)", pS3, bS3, err)
	}
	pFile, bFile, err := ParentURI("file:///content/stage3/seg_0000.mp4")
	if err != nil || pFile != "file:///content/stage3" || bFile != "seg_0000.mp4" {
		t.Fatalf("ParentURI file got (%q, %q, %v)", pFile, bFile, err)
	}
}

func TestOpenURI_GDriveMultiAccountRcloneAndRoundtrip(t *testing.T) {
	// G162-01: Single process concurrently accesses default, @models_ro, and @archive_a
	// with independent Bearer tokens, distinct root_folder_id, and lossless URI() roundtrip.
	var (
		mu       sync.Mutex
		seenAuth = make(map[string]int)
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenAuth[r.Header.Get("Authorization")]++
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(gdriveListResponse{})
	}))
	defer srv.Close()

	rcloneContent := `
[gdrive]
type = drive
root_folder_id = root-default
token = {"access_token":"tok-default","refresh_token":"ref-default","expiry":"2099-01-01T00:00:00Z"}

[models_ro]
type = drive
client_id = cid-models
client_secret = csec-models
root_folder_id = root-models
token = {"access_token":"tok-models","refresh_token":"ref-models","expiry":"2099-01-01T00:00:00Z"}

[archive_a]
type = drive
client_id = cid-archive-a
client_secret = csec-archive-a
root_folder_id = root-archive-a
token = {"access_token":"tok-archive-a","refresh_token":"ref-archive-a","expiry":"2099-01-01T00:00:00Z"}
`
	confPath := filepath.Join(t.TempDir(), "rclone.conf")
	if err := os.WriteFile(confPath, []byte(rcloneContent), 0o600); err != nil {
		t.Fatalf("write rclone.conf: %v", err)
	}
	t.Setenv("VFS_GDRIVE_RCLONE_CONF", confPath)
	t.Setenv("VFS_GDRIVE_RCLONE_REMOTE", "gdrive")
	t.Setenv("VFS_GDRIVE_ACCESS_TOKEN", "tok-fallback-should-not-be-used")

	baseOpt := WithGDriveConfig(GDriveConfig{
		HTTPClient:    srv.Client(),
		BaseURL:       srv.URL,
		UploadBaseURL: srv.URL,
	})

	defaultFS, err := OpenURI(context.Background(), "gdrive://dervgen/work", baseOpt)
	if err != nil {
		t.Fatalf("OpenURI default: %v", err)
	}
	if got := defaultFS.URI("seg.tar"); got != "gdrive://dervgen/work/seg.tar" {
		t.Fatalf("defaultFS.URI = %q, want legacy format without @alias", got)
	}

	modelsFS, err := OpenURI(context.Background(), "gdrive://@models_ro/dervgen/data/models", baseOpt)
	if err != nil {
		t.Fatalf("OpenURI @models_ro: %v", err)
	}
	if got := modelsFS.URI("wan21.safetensors"); got != "gdrive://@models_ro/dervgen/data/models/wan21.safetensors" {
		t.Fatalf("modelsFS.URI = %q", got)
	}

	archiveFS, err := OpenURI(context.Background(), "gdrive://@archive_a/dervgen/work/p1", baseOpt)
	if err != nil {
		t.Fatalf("OpenURI @archive_a: %v", err)
	}
	if got := archiveFS.URI("manifest.json"); got != "gdrive://@archive_a/dervgen/work/p1/manifest.json" {
		t.Fatalf("archiveFS.URI = %q", got)
	}

	// Trigger API calls on all three backends to confirm token isolation.
	_, _ = defaultFS.Stat(context.Background(), "probe.txt")
	_, _ = modelsFS.Stat(context.Background(), "probe.txt")
	_, _ = archiveFS.Stat(context.Background(), "probe.txt")

	mu.Lock()
	defer mu.Unlock()
	for _, wantTok := range []string{"Bearer tok-default", "Bearer tok-models", "Bearer tok-archive-a"} {
		if seenAuth[wantTok] == 0 {
			t.Fatalf("expected request with %q, seen=%v", wantTok, seenAuth)
		}
	}
	if seenAuth["Bearer tok-fallback-should-not-be-used"] != 0 {
		t.Fatalf("unexpected fallback token used: %v", seenAuth)
	}

	// NEG-162-01: Unknown @alias MUST fail closed with ErrNotFound and NEVER fall back to default account.
	_, err = OpenURI(context.Background(), "gdrive://@typo_acct/dervgen/work", baseOpt)
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for unknown @typo_acct, got %v", err)
	}
}

func TestOpenURI_GDriveAccountsJSONAndMapOption(t *testing.T) {
	t.Setenv("VFS_GDRIVE_RCLONE_CONF", "")
	t.Setenv("VFS_GDRIVE_TOKEN_JSON", "")
	t.Setenv("VFS_GDRIVE_ACCESS_TOKEN", "tok-default-env")
	t.Setenv("VFS_GDRIVE_ACCOUNTS_JSON", `{
		"archive_b": {
			"access_token": "tok-archive-b",
			"root_folder_id": "folder-b"
		}
	}`)

	fsB, err := OpenURI(context.Background(), "gdrive://@archive_b/dervgen/work/p2")
	if err != nil {
		t.Fatalf("OpenURI from VFS_GDRIVE_ACCOUNTS_JSON: %v", err)
	}
	if got := fsB.URI("seg_0000.tar"); got != "gdrive://@archive_b/dervgen/work/p2/seg_0000.tar" {
		t.Fatalf("fsB.URI = %q", got)
	}
	gdB, ok := fsB.(*GDrive)
	if !ok || gdB.rootFolderID != "folder-b" {
		t.Fatalf("expected rootFolderID=folder-b, got %+v", gdB)
	}

	// Programmatic WithGDriveAccountMap takes priority over env.
	fsMap, err := OpenURI(context.Background(), "gdrive://@prog_acct/dervgen/data",
		WithGDriveAccountMap(map[string]GDriveConfig{
			"prog_acct": {
				TokenSource:  StaticToken("tok-prog"),
				RootFolderID: "folder-prog",
			},
		}),
	)
	if err != nil {
		t.Fatalf("OpenURI WithGDriveAccountMap: %v", err)
	}
	if got := fsMap.URI("scene.flpk"); got != "gdrive://@prog_acct/dervgen/data/scene.flpk" {
		t.Fatalf("fsMap.URI = %q", got)
	}

	// NEG-162-01: unknown alias still fails closed even when VFS_GDRIVE_ACCESS_TOKEN is set.
	if _, err := OpenURI(context.Background(), "gdrive://@missing_acct/dervgen/work"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for @missing_acct, got %v", err)
	}
}
