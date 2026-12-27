package vfs

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/dervgen/solum/core/internal/testutil"
)

type mockS3Backend struct {
	mu      sync.Mutex
	server  *httptest.Server
	objects map[string][]byte
	auths   []string
}

func newMockS3Backend(t *testing.T, wantAccessKey, wantRegion, wantBucket string) *mockS3Backend {
	t.Helper()
	b := &mockS3Backend{
		objects: make(map[string][]byte),
	}
	b.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		b.mu.Lock()
		b.auths = append(b.auths, auth)
		b.mu.Unlock()

		wantPrefix := "AWS4-HMAC-SHA256 Credential=" + wantAccessKey + "/"
		if !strings.HasPrefix(auth, wantPrefix) || !strings.Contains(auth, "/"+wantRegion+"/s3/aws4_request") {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("credential or region mismatch: " + auth))
			return
		}

		trimmed := strings.TrimPrefix(r.URL.Path, "/")
		prefix := wantBucket + "/"
		if !strings.HasPrefix(trimmed, prefix) {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		key := strings.TrimPrefix(trimmed, prefix)

		b.mu.Lock()
		defer b.mu.Unlock()
		switch r.Method {
		case http.MethodPut:
			data, _ := io.ReadAll(r.Body)
			b.objects[key] = data
			w.Header().Set("ETag", `"mock-etag"`)
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			data, ok := b.objects[key]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Length", strconv.Itoa(len(data)))
			w.Header().Set("ETag", `"mock-etag"`)
			_, _ = w.Write(data)
		case http.MethodHead:
			data, ok := b.objects[key]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Length", strconv.Itoa(len(data)))
			w.Header().Set("ETag", `"mock-etag"`)
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	return b
}

func TestOpenURI_MultiProfileS3EnvJSONAndFile(t *testing.T) {
	baseG := runtime.NumGoroutine()
	defer testutil.VerifyNoGoroutineLeaks(t, baseG)

	bceSrv := newMockS3Backend(t, "AK_BCE_BJ", "bj", "vfx-data")
	defer bceSrv.server.Close()
	minioSrv := newMockS3Backend(t, "AK_MINIO_EAST", "us-east-1", "packs")
	defer minioSrv.server.Close()

	// Credentials via env: JSON and env: AK:SK and env: prefix pair.
	t.Setenv("TEST_BCE_CREDS", `{"access_key_id":"AK_BCE_BJ","secret_access_key":"SK_BCE_BJ"}`)
	t.Setenv("TEST_MINIO_ACCESS_KEY_ID", "AK_MINIO_EAST")
	t.Setenv("TEST_MINIO_SECRET_ACCESS_KEY", "SK_MINIO_EAST")

	// Set legacy VFS_S3_* to trap any accidental fallback.
	t.Setenv("VFS_S3_ENDPOINT", "http://127.0.0.1:1")
	t.Setenv("VFS_S3_ACCESS_KEY", "AK_LEGACY_TRAP")
	t.Setenv("VFS_S3_SECRET_KEY", "SK_LEGACY_TRAP")

	// 1. VFS_PROFILES_JSON inline multi-profile routing in the same process.
	profilesJSON := fmt.Sprintf(`{
		"bce-bj": {
			"scheme": "s3",
			"vendor": "bce-bos",
			"region": "bj",
			"endpoint": %q,
			"path_style": true,
			"credentials_ref": "env:TEST_BCE_CREDS"
		},
		"minio-east": {
			"scheme": "s3",
			"vendor": "minio",
			"region": "us-east-1",
			"endpoint": %q,
			"path_style": true,
			"credentials_ref": "env:TEST_MINIO"
		}
	}`, bceSrv.server.URL, minioSrv.server.URL)
	t.Setenv(EnvVFSProfilesJSON, profilesJSON)
	t.Setenv(EnvVFSProfilesFile, "")

	ctx := context.Background()
	bceFS, err := OpenURI(ctx, "s3://@bce-bj/vfx-data/sim", WithHTTPClient(bceSrv.server.Client()))
	if err != nil {
		t.Fatalf("OpenURI @bce-bj: %v", err)
	}
	minioFS, err := OpenURI(ctx, "s3://@minio-east/packs/scenes", WithHTTPClient(minioSrv.server.Client()))
	if err != nil {
		t.Fatalf("OpenURI @minio-east: %v", err)
	}

	if got := bceFS.URI("smoke.vdb"); got != "s3://@bce-bj/vfx-data/sim/smoke.vdb" {
		t.Fatalf("bceFS.URI = %q", got)
	}
	if got := minioFS.URI("sponza.tar.zst"); got != "s3://@minio-east/packs/scenes/sponza.tar.zst" {
		t.Fatalf("minioFS.URI = %q", got)
	}

	if _, err := bceFS.Put(ctx, "smoke.vdb", strings.NewReader("vdb-bce"), &PutOptions{ContentLength: 7}); err != nil {
		t.Fatalf("bceFS.Put: %v", err)
	}
	if _, err := minioFS.Put(ctx, "sponza.tar.zst", strings.NewReader("pack-minio"), &PutOptions{ContentLength: 10}); err != nil {
		t.Fatalf("minioFS.Put: %v", err)
	}

	rcBCE, _, err := bceFS.Open(ctx, "smoke.vdb")
	if err != nil {
		t.Fatalf("bceFS.Open: %v", err)
	}
	gotBCE, _ := io.ReadAll(rcBCE)
	_ = rcBCE.Close()
	if !bytes.Equal(gotBCE, []byte("vdb-bce")) {
		t.Fatalf("bceFS data = %q", gotBCE)
	}

	rcMinio, _, err := minioFS.Open(ctx, "sponza.tar.zst")
	if err != nil {
		t.Fatalf("minioFS.Open: %v", err)
	}
	gotMinio, _ := io.ReadAll(rcMinio)
	_ = rcMinio.Close()
	if !bytes.Equal(gotMinio, []byte("pack-minio")) {
		t.Fatalf("minioFS data = %q", gotMinio)
	}

	// Confirm strict isolation between the two mock S3 endpoints.
	if _, _, err := minioFS.Open(ctx, "smoke.vdb"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected smoke.vdb absent on minio-east, got %v", err)
	}

	// 2. VFS_PROFILES_FILE with {"profiles": {...}} wrapper + colon-format env credentials.
	t.Setenv("TEST_COLON_CREDS", "AK_BCE_BJ:SK_BCE_BJ")
	profilesDoc := fmt.Sprintf(`{
		"profiles": {
			"bce-bj": {
				"scheme": "s3",
				"vendor": "bce-bos",
				"region": "bj",
				"endpoint": %q,
				"path_style": true,
				"credentials_ref": "env:TEST_COLON_CREDS"
			}
		}
	}`, bceSrv.server.URL)
	profFile := filepath.Join(t.TempDir(), "profiles.json")
	if err := os.WriteFile(profFile, []byte(profilesDoc), 0o600); err != nil {
		t.Fatalf("write profiles.json: %v", err)
	}
	t.Setenv(EnvVFSProfilesJSON, "")
	t.Setenv(EnvVFSProfilesFile, profFile)

	fileBCEFS, err := OpenURI(ctx, "s3://@bce-bj/vfx-data/sim", WithHTTPClient(bceSrv.server.Client()))
	if err != nil {
		t.Fatalf("OpenURI from VFS_PROFILES_FILE: %v", err)
	}
	st, err := fileBCEFS.Stat(ctx, "smoke.vdb")
	if err != nil || st.Size != 7 {
		t.Fatalf("fileBCEFS.Stat = (%+v, %v)", st, err)
	}

	// 3. Programmatic WithProfiles & WithS3ProfileMap override env cleanly.
	t.Setenv(EnvVFSProfilesFile, "")
	progFS, err := OpenURI(ctx, "s3://@minio-east/packs/scenes",
		WithS3ProfileMap(map[string]S3Config{
			"minio-east": {
				HTTPClient:      minioSrv.server.Client(),
				Endpoint:        minioSrv.server.URL,
				Region:          "us-east-1",
				AccessKeyID:     "AK_MINIO_EAST",
				SecretAccessKey: "SK_MINIO_EAST",
				PathStyle:       true,
			},
		}),
	)
	if err != nil {
		t.Fatalf("OpenURI WithS3ProfileMap: %v", err)
	}
	if _, err := progFS.Stat(ctx, "sponza.tar.zst"); err != nil {
		t.Fatalf("progFS.Stat: %v", err)
	}
}

func TestOpenURI_CoexistenceS3AndGDriveUnifiedProfiles(t *testing.T) {
	baseG := runtime.NumGoroutine()
	defer testutil.VerifyNoGoroutineLeaks(t, baseG)

	s3Srv := newMockS3Backend(t, "AK_UNIFIED", "ap-east-1", "renders")
	defer s3Srv.server.Close()

	var (
		gdMu       sync.Mutex
		gdSeenAuth []string
	)
	gdSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gdMu.Lock()
		gdSeenAuth = append(gdSeenAuth, r.Header.Get("Authorization"))
		gdMu.Unlock()
		_ = json.NewEncoder(w).Encode(gdriveListResponse{})
	}))
	defer gdSrv.Close()

	t.Setenv("TEST_GD_TOKEN", "tok-unified-drive")
	t.Setenv(EnvVFSProfilesFile, "")
	t.Setenv(EnvVFSProfilesJSON, fmt.Sprintf(`{
		"cloud-s3": {
			"scheme": "s3",
			"vendor": "s3-compatible",
			"region": "ap-east-1",
			"endpoint": %q,
			"path_style": true,
			"access_key_id": "AK_UNIFIED",
			"secret_access_key": "SK_UNIFIED"
		},
		"drive-prod": {
			"scheme": "gdrive",
			"vendor": "google-drive",
			"root_folder_id": "folder-unified",
			"base_url": %q,
			"upload_base_url": %q,
			"credentials_ref": "env:TEST_GD_TOKEN"
		}
	}`, s3Srv.server.URL, gdSrv.URL, gdSrv.URL))

	ctx := context.Background()
	s3FS, err := OpenURI(ctx, "s3://@cloud-s3/renders/shot01", WithHTTPClient(s3Srv.server.Client()))
	if err != nil {
		t.Fatalf("OpenURI s3 @cloud-s3: %v", err)
	}
	gdFS, err := OpenURI(ctx, "gdrive://@drive-prod/workspace/shot01", WithHTTPClient(gdSrv.Client()))
	if err != nil {
		t.Fatalf("OpenURI gdrive @drive-prod: %v", err)
	}

	if _, err := s3FS.Put(ctx, "0001.exr", strings.NewReader("exr-bytes"), &PutOptions{ContentLength: 9}); err != nil {
		t.Fatalf("s3FS.Put: %v", err)
	}
	_, _ = gdFS.Stat(ctx, "0001.exr")

	if got := s3FS.URI("0001.exr"); got != "s3://@cloud-s3/renders/shot01/0001.exr" {
		t.Fatalf("s3FS.URI = %q", got)
	}
	if got := gdFS.URI("0001.exr"); got != "gdrive://@drive-prod/workspace/shot01/0001.exr" {
		t.Fatalf("gdFS.URI = %q", got)
	}
	gdImpl, ok := gdFS.(*GDrive)
	if !ok || gdImpl.rootFolderID != "folder-unified" {
		t.Fatalf("expected rootFolderID=folder-unified, got %+v", gdImpl)
	}

	gdMu.Lock()
	defer gdMu.Unlock()
	if len(gdSeenAuth) == 0 || gdSeenAuth[0] != "Bearer tok-unified-drive" {
		t.Fatalf("expected Bearer tok-unified-drive, got %v", gdSeenAuth)
	}

	// Verify ParentURI preserves s3://@profile/container/dir cleanly.
	parent, base, pErr := ParentURI("s3://@cloud-s3/renders/shot01/0001.exr?aov=beauty#/grids/density")
	if pErr != nil || parent != "s3://@cloud-s3/renders/shot01" || base != "0001.exr" {
		t.Fatalf("ParentURI multi-profile s3 = (%q, %q, %v)", parent, base, pErr)
	}
}

func TestOpenURI_NEG33902_FailClosedProbes(t *testing.T) {
	baseG := runtime.NumGoroutine()
	defer testutil.VerifyNoGoroutineLeaks(t, baseG)

	// Populate default single-account env vars to verify missing @profile NEVER falls back.
	t.Setenv("VFS_S3_ENDPOINT", "https://s3.example.com")
	t.Setenv("VFS_S3_REGION", "us-east-1")
	t.Setenv("VFS_S3_ACCESS_KEY", "AK_DEFAULT")
	t.Setenv("VFS_S3_SECRET_KEY", "SK_DEFAULT")
	t.Setenv("VFS_GDRIVE_ACCESS_TOKEN", "tok-default-should-never-fallback")
	t.Setenv("VFS_GDRIVE_RCLONE_CONF", "")
	t.Setenv("VFS_GDRIVE_ACCOUNTS_JSON", "")
	t.Setenv(EnvVFSProfilesFile, "")
	t.Setenv(EnvVFSProfilesJSON, `{
		"bce-bj": {
			"scheme": "s3",
			"vendor": "bce-bos",
			"region": "bj",
			"endpoint": "https://s3.example.com",
			"access_key_id": "AK_BCE",
			"secret_access_key": "SK_BCE"
		},
		"drive-prod": {
			"scheme": "gdrive",
			"access_token": "tok-drive-prod"
		},
		"broken-env-s3": {
			"scheme": "s3",
			"endpoint": "https://s3.example.com",
			"credentials_ref": "env:VFS_DEFINITELY_UNSET_SECRET_339"
		}
	}`)

	ctx := context.Background()

	// 1. Missing @profile MUST fail closed (ErrProfileNotFound & ErrNotFound), never falling back to VFS_S3_* / VFS_GDRIVE_*.
	if _, err := OpenURI(ctx, "s3://@unknown-s3/bucket/prefix"); !errors.Is(err, ErrProfileNotFound) || !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrProfileNotFound+ErrNotFound for missing s3 profile, got %v", err)
	}
	if _, err := OpenURI(ctx, "gdrive://@unknown-gd/workspace/prefix"); !errors.Is(err, ErrProfileNotFound) || !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrProfileNotFound+ErrNotFound for missing gdrive profile, got %v", err)
	}

	// 2. Scheme mismatch MUST fail closed with ErrProfileSchemeMismatch.
	if _, err := OpenURI(ctx, "gdrive://@bce-bj/workspace/prefix"); !errors.Is(err, ErrProfileSchemeMismatch) {
		t.Fatalf("expected ErrProfileSchemeMismatch for gdrive://@bce-bj, got %v", err)
	}
	if _, err := OpenURI(ctx, "s3://@drive-prod/bucket/prefix"); !errors.Is(err, ErrProfileSchemeMismatch) {
		t.Fatalf("expected ErrProfileSchemeMismatch for s3://@drive-prod, got %v", err)
	}

	// Cross-scheme mismatch across programmatic maps also fails closed.
	if _, err := OpenURI(ctx, "s3://@prog-gd/bucket/prefix",
		WithGDriveAccountMap(map[string]GDriveConfig{"prog-gd": {TokenSource: StaticToken("tok")}}),
	); !errors.Is(err, ErrProfileSchemeMismatch) {
		t.Fatalf("expected ErrProfileSchemeMismatch for s3 referencing gdrive map, got %v", err)
	}
	if _, err := OpenURI(ctx, "gdrive://@prog-s3/workspace/prefix",
		WithS3ProfileMap(map[string]S3Config{"prog-s3": {Endpoint: "https://s3.example.com"}}),
	); !errors.Is(err, ErrProfileSchemeMismatch) {
		t.Fatalf("expected ErrProfileSchemeMismatch for gdrive referencing s3 map, got %v", err)
	}

	// 3. Embedded credentials rejected in OpenURI.
	for _, raw := range []string{
		"s3://ak:sk@render-out/frame.exr",
		"gdrive://archive_a:supersecret@workspace/work/seg.mp4",
		"https://user:pass@cdn.example.com/renders/frame.exr",
	} {
		if _, err := OpenURI(ctx, raw); !errors.Is(err, ErrEmbeddedCredentials) {
			t.Fatalf("OpenURI(%q) expected ErrEmbeddedCredentials, got %v", raw, err)
		}
	}

	// 4. Double-encoded traversal (%252e) and single-encoded traversal (%2e/%2f) rejected in OpenURI.
	for _, raw := range []string{
		"s3://@bce-bj/bucket/%252e%252e/secret",
		"s3://bucket/%2e%2e/secret",
		"gdrive://@drive-prod/workspace/%252e%252e/secret",
	} {
		if _, err := OpenURI(ctx, raw); !errors.Is(err, ErrEncodedTraversal) {
			t.Fatalf("OpenURI(%q) expected ErrEncodedTraversal, got %v", raw, err)
		}
	}

	// 5. Forbidden vendor/region schemes rejected in OpenURI.
	for _, raw := range []string{
		"amazons3://bucket/key",
		"bce-bj-s3://bucket/key",
		"aliyuns3://bucket/key",
		"r2-s3://bucket/key",
		"minio-s3://bucket/key",
		"aliyun-oss-s3://bucket/key",
	} {
		if _, err := OpenURI(ctx, raw); !errors.Is(err, ErrUnsupportedScheme) {
			t.Fatalf("OpenURI(%q) expected ErrUnsupportedScheme, got %v", raw, err)
		}
	}

	// 6. Unresolved env: credentials_ref fails closed with ErrPermission.
	if _, err := OpenURI(ctx, "s3://@broken-env-s3/bucket/prefix"); !errors.Is(err, ErrPermission) {
		t.Fatalf("expected ErrPermission for unset env credentials_ref, got %v", err)
	}

	// 7. Legacy non-profile s3://bucket/prefix still works with VFS_S3_* backwards compatibility,
	//    and URI bucket/prefix override defaults in WithS3Config consistently (P2-6).
	legacyS3, err := OpenURI(ctx, "s3://legacy-bucket/prefix", WithS3Config(S3Config{
		Bucket: "stale-bucket",
		Prefix: "stale-prefix",
	}))
	if err != nil {
		t.Fatalf("legacy s3:// should remain backwards compatible: %v", err)
	}
	if got := legacyS3.URI("item.exr"); got != "s3://legacy-bucket/prefix/item.exr" {
		t.Fatalf("legacyS3.URI = %q", got)
	}

	// 8. P1-2: WithGDriveConfig(defaultCfg) containing a default TokenSource/RootFolderID/RemoteAlias
	//    MUST NOT hijack or silently satisfy a named @profile URI.
	defaultGDCfg := WithGDriveConfig(GDriveConfig{
		TokenSource:  StaticToken("tok-default-cfg-must-not-hijack"),
		RootFolderID: "default-root-must-not-leak",
		RemoteAlias:  "default-alias",
	})
	if _, err := OpenURI(ctx, "gdrive://@unknown-gd/workspace/prefix", defaultGDCfg); !errors.Is(err, ErrProfileNotFound) || !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrProfileNotFound+ErrNotFound for @unknown-gd even with default WithGDriveConfig, got %v", err)
	}
	if _, err := OpenURI(ctx, "gdrive://@bce-bj/workspace/prefix", defaultGDCfg); !errors.Is(err, ErrProfileSchemeMismatch) {
		t.Fatalf("expected ErrProfileSchemeMismatch for gdrive://@bce-bj even with default WithGDriveConfig, got %v", err)
	}
	namedGD, err := OpenURI(ctx, "gdrive://@drive-prod/workspace/shot01", defaultGDCfg)
	if err != nil {
		t.Fatalf("OpenURI @drive-prod with default WithGDriveConfig: %v", err)
	}
	gdImpl, ok := namedGD.(*GDrive)
	if !ok {
		t.Fatalf("expected *GDrive, got %T", namedGD)
	}
	if gdImpl.remoteAlias != "drive-prod" {
		t.Fatalf("expected remoteAlias=drive-prod, got %q", gdImpl.remoteAlias)
	}
	if gdImpl.rootFolderID == "default-root-must-not-leak" {
		t.Fatalf("default WithGDriveConfig RootFolderID leaked into @drive-prod")
	}
	tok, tokErr := gdImpl.tokenSource.Token(ctx)
	if tokErr != nil || tok != "tok-drive-prod" {
		t.Fatalf("expected @drive-prod token 'tok-drive-prod', got (%q, %v)", tok, tokErr)
	}

	// 9. P2-6: Ambiguous {"profiles": {...}} wrapper combined with sibling keys MUST fail closed.
	for _, ambiguous := range []string{
		`{"profiles":{"bce-bj":{"scheme":"s3"}},"sibling":{"scheme":"s3"}}`,
		`{"schema_version":"1.0.0","profiles":{"bce-bj":{"scheme":"s3"}}}`,
	} {
		if _, err := ParseProfilesJSON(ambiguous); !errors.Is(err, ErrInvalidURI) {
			t.Fatalf("ParseProfilesJSON(%s) expected ErrInvalidURI, got %v", ambiguous, err)
		}
	}

	// 10. P0-1: OpenURI accepts real SigV4 / GCS V4 presigned HTTPS URLs containing %2F and valueless flags.
	for _, presigned := range []string{
		"https://minio.internal:9000/vfx-data/shot01.exr?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20261228%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Signature=deadbeef99",
		"https://storage.googleapis.com/vfx-bucket/scene.vdb?uploads&X-Goog-Credential=sa%40proj.iam%2F20261228%2Fauto%2Fstorage%2Fgoog4_request&X-Goog-Signature=cafebabe",
	} {
		if _, err := OpenURI(ctx, presigned); err != nil {
			t.Fatalf("OpenURI(%q) unexpectedly rejected valid presigned URL: %v", presigned, err)
		}
	}
}

func TestProfileRegistryValidationAndWithProfilesOption(t *testing.T) {
	baseG := runtime.NumGoroutine()
	defer testutil.VerifyNoGoroutineLeaks(t, baseG)

	// Invalid profile name rejected.
	if _, err := NewProfileRegistry(map[string]ProfileConfig{
		"Bad.Profile": {Scheme: "s3"},
	}); !errors.Is(err, ErrInvalidProfile) {
		t.Fatalf("expected ErrInvalidProfile, got %v", err)
	}

	// Scheme that disallows @profile rejected.
	if _, err := NewProfileRegistry(map[string]ProfileConfig{
		"local-disk": {Scheme: "file"},
	}); !errors.Is(err, ErrProfileNotAllowed) {
		t.Fatalf("expected ErrProfileNotAllowed for file profile, got %v", err)
	}

	// Forbidden vendor scheme rejected.
	if _, err := NewProfileRegistry(map[string]ProfileConfig{
		"bad-vendor": {Scheme: "bce-bj-s3"},
	}); !errors.Is(err, ErrUnsupportedScheme) {
		t.Fatalf("expected ErrUnsupportedScheme for bce-bj-s3 profile, got %v", err)
	}

	reg, err := NewProfileRegistry(map[string]ProfileConfig{
		"z-s3":    {Scheme: "S3", Endpoint: "https://s3.example.com", Region: "us-west-2"},
		"a-vault": {Scheme: "vault", Endpoint: "https://vault.example.com"},
		"m-smb":   {Scheme: "smb", Endpoint: "nas.example.com"},
	})
	if err != nil {
		t.Fatalf("NewProfileRegistry: %v", err)
	}
	names := reg.Names()
	if len(names) != 3 || names[0] != "a-vault" || names[1] != "m-smb" || names[2] != "z-s3" {
		t.Fatalf("unexpected Names(): %v", names)
	}
	prof, ok := reg.Get("z-s3")
	if !ok || prof.Scheme != "s3" {
		t.Fatalf("Get(z-s3) = (%+v, %v)", prof, ok)
	}

	// WithProfiles and WithProfileRegistry work cleanly in OpenURI.
	s3Srv := newMockS3Backend(t, "AK_OPT", "eu-west-1", "opt-bucket")
	defer s3Srv.server.Close()
	t.Setenv(EnvVFSProfilesJSON, "")
	t.Setenv(EnvVFSProfilesFile, "")

	fsViaProfiles, err := OpenURI(context.Background(), "s3://@opt-s3/opt-bucket/p",
		WithHTTPClient(s3Srv.server.Client()),
		WithProfiles(map[string]ProfileConfig{
			"opt-s3": {
				Scheme:          "s3",
				Region:          "eu-west-1",
				Endpoint:        s3Srv.server.URL,
				PathStyle:       true,
				AccessKeyID:     "AK_OPT",
				SecretAccessKey: "SK_OPT",
			},
		}),
	)
	if err != nil {
		t.Fatalf("OpenURI WithProfiles: %v", err)
	}
	if _, err := fsViaProfiles.Put(context.Background(), "hello.txt", strings.NewReader("hi"), &PutOptions{ContentLength: 2}); err != nil {
		t.Fatalf("fsViaProfiles.Put: %v", err)
	}

	optReg, err := NewProfileRegistry(map[string]ProfileConfig{
		"reg-s3": {
			Scheme:          "s3",
			Region:          "eu-west-1",
			Endpoint:        s3Srv.server.URL,
			PathStyle:       true,
			AccessKeyID:     "AK_OPT",
			SecretAccessKey: "SK_OPT",
		},
	})
	if err != nil {
		t.Fatalf("NewProfileRegistry optReg: %v", err)
	}
	fsViaReg, err := OpenURI(context.Background(), "s3://@reg-s3/opt-bucket/p",
		WithHTTPClient(s3Srv.server.Client()),
		WithProfileRegistry(optReg),
	)
	if err != nil {
		t.Fatalf("OpenURI WithProfileRegistry: %v", err)
	}
	if st, err := fsViaReg.Stat(context.Background(), "hello.txt"); err != nil || st.Size != 2 {
		t.Fatalf("fsViaReg.Stat = (%+v, %v)", st, err)
	}
}
