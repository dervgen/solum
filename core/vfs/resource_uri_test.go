package vfs

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestResourceURIGoldenValidVectorsV01ToV32(t *testing.T) {
	cases := []struct {
		id        string
		input     string
		scheme    string
		profile   string
		container string
		path      string
		revision  string
		query     map[string]string
		fragment  string
		canonical string
		parent    string
		basename  string
		redacted  string
	}{
		{
			id:        "V01_gdrive_default_compat",
			input:     "gdrive://workspace/work/ryan/seg_0001.mp4",
			scheme:    "gdrive",
			path:      "workspace/work/ryan/seg_0001.mp4",
			query:     map[string]string{},
			canonical: "gdrive://workspace/work/ryan/seg_0001.mp4",
			parent:    "gdrive://workspace/work/ryan",
			basename:  "seg_0001.mp4",
			redacted:  "gdrive://workspace/work/ryan/seg_0001.mp4",
		},
		{
			id:        "V02_gdrive_personal_profile",
			input:     "gdrive://@alice/workspace/tmp/bench/frame_0001.exr",
			scheme:    "gdrive",
			profile:   "alice",
			path:      "workspace/tmp/bench/frame_0001.exr",
			query:     map[string]string{},
			canonical: "gdrive://@alice/workspace/tmp/bench/frame_0001.exr",
			parent:    "gdrive://@alice/workspace/tmp/bench",
			basename:  "frame_0001.exr",
			redacted:  "gdrive://@alice/workspace/tmp/bench/frame_0001.exr",
		},
		{
			id:        "V03_gdrive_legacy_alias_at_compat",
			input:     "gdrive://models_ro@workspace/data/models/wan21.safetensors",
			scheme:    "gdrive",
			profile:   "models_ro",
			path:      "workspace/data/models/wan21.safetensors",
			query:     map[string]string{},
			canonical: "gdrive://@models_ro/workspace/data/models/wan21.safetensors",
			parent:    "gdrive://@models_ro/workspace/data/models",
			basename:  "wan21.safetensors",
			redacted:  "gdrive://@models_ro/workspace/data/models/wan21.safetensors",
		},
		{
			id:        "V04_s3_default_bucket_compat",
			input:     "s3://render-artifacts/proj1/0001.exr",
			scheme:    "s3",
			container: "render-artifacts",
			path:      "proj1/0001.exr",
			query:     map[string]string{},
			canonical: "s3://render-artifacts/proj1/0001.exr",
			parent:    "s3://render-artifacts/proj1",
			basename:  "0001.exr",
			redacted:  "s3://render-artifacts/proj1/0001.exr",
		},
		{
			id:        "V05_s3_profile_vdb_grid",
			input:     "s3://@bce-bj/vfx-data/smoke.vdb#/grids/temperature",
			scheme:    "s3",
			profile:   "bce-bj",
			container: "vfx-data",
			path:      "smoke.vdb",
			query:     map[string]string{},
			fragment:  "/grids/temperature",
			canonical: "s3://@bce-bj/vfx-data/smoke.vdb#/grids/temperature",
			parent:    "s3://@bce-bj/vfx-data",
			basename:  "smoke.vdb",
			redacted:  "s3://@bce-bj/vfx-data/smoke.vdb#/grids/temperature",
		},
		{
			id:        "V06_s3_prod_aov_selector",
			input:     "s3://@region-prod/renders/shot01/0042.exr?aov=beauty,depth&colorspace=acescg",
			scheme:    "s3",
			profile:   "region-prod",
			container: "renders",
			path:      "shot01/0042.exr",
			query:     map[string]string{"aov": "beauty,depth", "colorspace": "acescg"},
			canonical: "s3://@region-prod/renders/shot01/0042.exr?aov=beauty,depth&colorspace=acescg",
			parent:    "s3://@region-prod/renders/shot01",
			basename:  "0042.exr",
			redacted:  "s3://@region-prod/renders/shot01/0042.exr?aov=beauty,depth&colorspace=acescg",
		},
		{
			id:        "V07_s3_archive_entry_fragment",
			input:     "s3://@minio-east/packs/sponza.tar.zst#/textures/brick_albedo.exr",
			scheme:    "s3",
			profile:   "minio-east",
			container: "packs",
			path:      "sponza.tar.zst",
			query:     map[string]string{},
			fragment:  "/textures/brick_albedo.exr",
			canonical: "s3://@minio-east/packs/sponza.tar.zst#/textures/brick_albedo.exr",
			parent:    "s3://@minio-east/packs",
			basename:  "sponza.tar.zst",
			redacted:  "s3://@minio-east/packs/sponza.tar.zst#/textures/brick_albedo.exr",
		},
		{
			id:        "V08_vault_compat_logical_path",
			input:     "vault://meshes/col.glb",
			scheme:    "vault",
			path:      "meshes/col.glb",
			query:     map[string]string{},
			canonical: "vault://meshes/col.glb",
			parent:    "vault://meshes",
			basename:  "col.glb",
			redacted:  "vault://meshes/col.glb",
		},
		{
			id:        "V09_vault_revision_pinning",
			input:     "vault://assets/hero_mech@v3",
			scheme:    "vault",
			path:      "assets/hero_mech",
			revision:  "v3",
			query:     map[string]string{},
			canonical: "vault://assets/hero_mech@v3",
			parent:    "vault://assets",
			basename:  "hero_mech",
			redacted:  "vault://assets/hero_mech@v3",
		},
		{
			id:        "V10_vault_profile_rev_selectors_sorted_and_submesh",
			input:     "VAULT://@prod/assets/hero_mech@v3?res=2k&lod=1&format=ktx2#/meshes/left_arm",
			scheme:    "vault",
			profile:   "prod",
			path:      "assets/hero_mech",
			revision:  "v3",
			query:     map[string]string{"format": "ktx2", "lod": "1", "res": "2k"},
			fragment:  "/meshes/left_arm",
			canonical: "vault://@prod/assets/hero_mech@v3?format=ktx2&lod=1&res=2k#/meshes/left_arm",
			parent:    "vault://@prod/assets",
			basename:  "hero_mech",
			redacted:  "vault://@prod/assets/hero_mech@v3?format=ktx2&lod=1&res=2k#/meshes/left_arm",
		},
		{
			id:        "V11_vault_sha256_revision_variant_axis_texture",
			input:     "vault://@studio-us/assets/pbr_wall@sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855?variant.weather=rain&res=4k#/textures/normal",
			scheme:    "vault",
			profile:   "studio-us",
			path:      "assets/pbr_wall",
			revision:  "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
			query:     map[string]string{"res": "4k", "variant.weather": "rain"},
			fragment:  "/textures/normal",
			canonical: "vault://@studio-us/assets/pbr_wall@sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855?res=4k&variant.weather=rain#/textures/normal",
			parent:    "vault://@studio-us/assets",
			basename:  "pbr_wall",
			redacted:  "vault://@studio-us/assets/pbr_wall@sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855?res=4k&variant.weather=rain#/textures/normal",
		},
		{
			id:        "V12_smb_profile_share",
			input:     "smb://@nas-bj/render-share/shot01/0001.exr",
			scheme:    "smb",
			profile:   "nas-bj",
			container: "render-share",
			path:      "shot01/0001.exr",
			query:     map[string]string{},
			canonical: "smb://@nas-bj/render-share/shot01/0001.exr",
			parent:    "smb://@nas-bj/render-share/shot01",
			basename:  "0001.exr",
			redacted:  "smb://@nas-bj/render-share/shot01/0001.exr",
		},
		{
			id:        "V13_file_abs_posix",
			input:     "file:///data/scenes/bunny.obj",
			scheme:    "file",
			path:      "/data/scenes/bunny.obj",
			query:     map[string]string{},
			canonical: "file:///data/scenes/bunny.obj",
			parent:    "file:///data/scenes",
			basename:  "bunny.obj",
			redacted:  "file:///data/scenes/bunny.obj",
		},
		{
			id:        "V14_file_localhost_normalized",
			input:     "file://localhost/data/scenes/bunny.obj",
			scheme:    "file",
			path:      "/data/scenes/bunny.obj",
			query:     map[string]string{},
			canonical: "file:///data/scenes/bunny.obj",
			parent:    "file:///data/scenes",
			basename:  "bunny.obj",
			redacted:  "file:///data/scenes/bunny.obj",
		},
		{
			id:        "V15_https_presigned_redaction",
			input:     "https://cdn.example.com/renders/frame.exr?X-Amz-Signature=deadbeef&X-Amz-Credential=AKIA123&part=1",
			scheme:    "https",
			container: "cdn.example.com",
			path:      "renders/frame.exr",
			query:     map[string]string{"X-Amz-Credential": "AKIA123", "X-Amz-Signature": "deadbeef", "part": "1"},
			canonical: "https://cdn.example.com/renders/frame.exr?X-Amz-Signature=deadbeef&X-Amz-Credential=AKIA123&part=1",
			parent:    "https://cdn.example.com/renders",
			basename:  "frame.exr",
			redacted:  "https://cdn.example.com/renders/frame.exr?X-Amz-Signature=REDACTED&X-Amz-Credential=REDACTED&part=1",
		},
		{
			id:        "V16_assets_engine_lod_material",
			input:     "assets://characters/knight.glb?lod=2#/materials/armor_steel",
			scheme:    "assets",
			path:      "characters/knight.glb",
			query:     map[string]string{"lod": "2"},
			fragment:  "/materials/armor_steel",
			canonical: "assets://characters/knight.glb?lod=2#/materials/armor_steel",
			parent:    "assets://characters",
			basename:  "knight.glb",
			redacted:  "assets://characters/knight.glb?lod=2#/materials/armor_steel",
		},
		{
			id:        "V17_engine_builtin_white_tex",
			input:     "engine://textures/white",
			scheme:    "engine",
			path:      "textures/white",
			query:     map[string]string{},
			canonical: "engine://textures/white",
			parent:    "engine://textures",
			basename:  "white",
			redacted:  "engine://textures/white",
		},
		{
			id:        "V18_cas_sha256",
			input:     "cas://sha256/e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
			scheme:    "cas",
			path:      "sha256/e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
			query:     map[string]string{},
			canonical: "cas://sha256/e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
			parent:    "cas://sha256",
			basename:  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
			redacted:  "cas://sha256/e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		},
		{
			id:        "V19_mem_store",
			input:     "mem://bench/frame_0001.exr",
			scheme:    "mem",
			path:      "bench/frame_0001.exr",
			query:     map[string]string{},
			canonical: "mem://bench/frame_0001.exr",
			parent:    "mem://bench",
			basename:  "frame_0001.exr",
			redacted:  "mem://bench/frame_0001.exr",
		},
		{
			id:        "V20_s3_usd_prim_fragment",
			input:     "s3://@aws-usw2/scenes/city.usd#/prims/World/Tower_01",
			scheme:    "s3",
			profile:   "aws-usw2",
			container: "scenes",
			path:      "city.usd",
			query:     map[string]string{},
			fragment:  "/prims/World/Tower_01",
			canonical: "s3://@aws-usw2/scenes/city.usd#/prims/World/Tower_01",
			parent:    "s3://@aws-usw2/scenes",
			basename:  "city.usd",
			redacted:  "s3://@aws-usw2/scenes/city.usd#/prims/World/Tower_01",
		},
		{
			id:        "V21_s3_r2_profile_rev_multi_selectors",
			input:     "s3://@cf-r2-eu/assets/chair.glb@v7?channel=normal,roughness&lod=0&res=1k",
			scheme:    "s3",
			profile:   "cf-r2-eu",
			container: "assets",
			path:      "chair.glb",
			revision:  "v7",
			query:     map[string]string{"channel": "normal,roughness", "lod": "0", "res": "1k"},
			canonical: "s3://@cf-r2-eu/assets/chair.glb@v7?channel=normal,roughness&lod=0&res=1k",
			parent:    "s3://@cf-r2-eu/assets",
			basename:  "chair.glb",
			redacted:  "s3://@cf-r2-eu/assets/chair.glb@v7?channel=normal,roughness&lod=0&res=1k",
		},
		{
			id:        "V22_s3_minio_dots_in_filename_aov",
			input:     "s3://@minio-east/render-out/Shot.01/frame.0001.exr?aov=beauty,diffuse_dir",
			scheme:    "s3",
			profile:   "minio-east",
			container: "render-out",
			path:      "Shot.01/frame.0001.exr",
			query:     map[string]string{"aov": "beauty,diffuse_dir"},
			canonical: "s3://@minio-east/render-out/Shot.01/frame.0001.exr?aov=beauty,diffuse_dir",
			parent:    "s3://@minio-east/render-out/Shot.01",
			basename:  "frame.0001.exr",
			redacted:  "s3://@minio-east/render-out/Shot.01/frame.0001.exr?aov=beauty,diffuse_dir",
		},
		{
			id:        "V23_vault_nested_archive_and_usd_prim",
			input:     "vault://@prod-eu/packs/env.tar.zst@v2?format=asir#/prims/World/Sky/Dome",
			scheme:    "vault",
			profile:   "prod-eu",
			path:      "packs/env.tar.zst",
			revision:  "v2",
			query:     map[string]string{"format": "asir"},
			fragment:  "/prims/World/Sky/Dome",
			canonical: "vault://@prod-eu/packs/env.tar.zst@v2?format=asir#/prims/World/Sky/Dome",
			parent:    "vault://@prod-eu/packs",
			basename:  "env.tar.zst",
			redacted:  "vault://@prod-eu/packs/env.tar.zst@v2?format=asir#/prims/World/Sky/Dome",
		},
		{
			id:        "V24_http_loopback_port_passthrough_raw_query",
			input:     "http://127.0.0.1:8083/api/v1/assets?z=1&a=2&token=abc123",
			scheme:    "http",
			container: "127.0.0.1:8083",
			path:      "api/v1/assets",
			query:     map[string]string{"a": "2", "token": "abc123", "z": "1"},
			canonical: "http://127.0.0.1:8083/api/v1/assets?z=1&a=2&token=abc123",
			parent:    "http://127.0.0.1:8083/api/v1",
			basename:  "assets",
			redacted:  "http://127.0.0.1:8083/api/v1/assets?z=1&a=2&token=REDACTED",
		},
		{
			id:        "V25_https_goog_sig_redaction_and_fragment",
			input:     "https://storage.googleapis.com/b/f.exr?X-Goog-Signature=sig999&X-Goog-Credential=cred999&part=3#/meshes/body",
			scheme:    "https",
			container: "storage.googleapis.com",
			path:      "b/f.exr",
			query:     map[string]string{"X-Goog-Credential": "cred999", "X-Goog-Signature": "sig999", "part": "3"},
			fragment:  "/meshes/body",
			canonical: "https://storage.googleapis.com/b/f.exr?X-Goog-Signature=sig999&X-Goog-Credential=cred999&part=3#/meshes/body",
			parent:    "https://storage.googleapis.com/b",
			basename:  "f.exr",
			redacted:  "https://storage.googleapis.com/b/f.exr?X-Goog-Signature=REDACTED&X-Goog-Credential=REDACTED&part=3#/meshes/body",
		},
		{
			id:        "V26_opfs_local_asset_selector",
			input:     "opfs://workspace/cache/scene.asir?res=512#/textures/albedo",
			scheme:    "opfs",
			path:      "workspace/cache/scene.asir",
			query:     map[string]string{"res": "512"},
			fragment:  "/textures/albedo",
			canonical: "opfs://workspace/cache/scene.asir?res=512#/textures/albedo",
			parent:    "opfs://workspace/cache",
			basename:  "scene.asir",
			redacted:  "opfs://workspace/cache/scene.asir?res=512#/textures/albedo",
		},
		{
			id:        "V27_idb_draft_variant_selector",
			input:     "idb://drafts/shot02/layout.json?variant=night",
			scheme:    "idb",
			path:      "drafts/shot02/layout.json",
			query:     map[string]string{"variant": "night"},
			canonical: "idb://drafts/shot02/layout.json?variant=night",
			parent:    "idb://drafts/shot02",
			basename:  "layout.json",
			redacted:  "idb://drafts/shot02/layout.json?variant=night",
		},
		{
			id:        "V28_assets_revision_sha256_pin",
			input:     "assets://props/crate.glb@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			scheme:    "assets",
			path:      "props/crate.glb",
			revision:  "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			query:     map[string]string{},
			canonical: "assets://props/crate.glb@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			parent:    "assets://props",
			basename:  "crate.glb",
			redacted:  "assets://props/crate.glb@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		},
		{
			id:        "V29_file_archive_animation_fragment",
			input:     "file:///opt/scenes/pack.zip#/animations/walk_cycle",
			scheme:    "file",
			path:      "/opt/scenes/pack.zip",
			query:     map[string]string{},
			fragment:  "/animations/walk_cycle",
			canonical: "file:///opt/scenes/pack.zip#/animations/walk_cycle",
			parent:    "file:///opt/scenes",
			basename:  "pack.zip",
			redacted:  "file:///opt/scenes/pack.zip#/animations/walk_cycle",
		},
		{
			id:        "V30_s3_profile_digits_underscore_vdb_grid",
			input:     "s3://@acct_01-cn/my-bucket/dir/item.vdb?colorspace=linear#/grids/density",
			scheme:    "s3",
			profile:   "acct_01-cn",
			container: "my-bucket",
			path:      "dir/item.vdb",
			query:     map[string]string{"colorspace": "linear"},
			fragment:  "/grids/density",
			canonical: "s3://@acct_01-cn/my-bucket/dir/item.vdb?colorspace=linear#/grids/density",
			parent:    "s3://@acct_01-cn/my-bucket/dir",
			basename:  "item.vdb",
			redacted:  "s3://@acct_01-cn/my-bucket/dir/item.vdb?colorspace=linear#/grids/density",
		},
		{
			id:        "V31_https_s3_sigv4_presigned_encoded_slash",
			input:     "https://minio.internal:9000/vfx-data/shot01.exr?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20261228%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Signature=deadbeef99",
			scheme:    "https",
			container: "minio.internal:9000",
			path:      "vfx-data/shot01.exr",
			query: map[string]string{
				"X-Amz-Algorithm":  "AWS4-HMAC-SHA256",
				"X-Amz-Credential": "AKIAIOSFODNN7EXAMPLE%2F20261228%2Fus-east-1%2Fs3%2Faws4_request",
				"X-Amz-Signature":  "deadbeef99",
			},
			canonical: "https://minio.internal:9000/vfx-data/shot01.exr?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20261228%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Signature=deadbeef99",
			parent:    "https://minio.internal:9000/vfx-data",
			basename:  "shot01.exr",
			redacted:  "https://minio.internal:9000/vfx-data/shot01.exr?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=REDACTED&X-Amz-Signature=REDACTED",
		},
		{
			id:        "V32_https_gcs_v4_presigned_and_valueless_flag",
			input:     "https://storage.googleapis.com/vfx-bucket/scene.vdb?uploads&X-Goog-Credential=sa%40proj.iam%2F20261228%2Fauto%2Fstorage%2Fgoog4_request&X-Goog-Signature=cafebabe",
			scheme:    "https",
			container: "storage.googleapis.com",
			path:      "vfx-bucket/scene.vdb",
			query: map[string]string{
				"X-Goog-Credential": "sa%40proj.iam%2F20261228%2Fauto%2Fstorage%2Fgoog4_request",
				"X-Goog-Signature":  "cafebabe",
				"uploads":           "",
			},
			canonical: "https://storage.googleapis.com/vfx-bucket/scene.vdb?uploads&X-Goog-Credential=sa%40proj.iam%2F20261228%2Fauto%2Fstorage%2Fgoog4_request&X-Goog-Signature=cafebabe",
			parent:    "https://storage.googleapis.com/vfx-bucket",
			basename:  "scene.vdb",
			redacted:  "https://storage.googleapis.com/vfx-bucket/scene.vdb?uploads&X-Goog-Credential=REDACTED&X-Goog-Signature=REDACTED",
		},
	}

	if len(cases) != 32 {
		t.Fatalf("expected 32 valid golden vectors, got %d", len(cases))
	}

	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			got, err := ParseResourceURI(tc.input)
			if err != nil {
				t.Fatalf("ParseResourceURI(%q) unexpected error: %v", tc.input, err)
			}
			if got.Scheme != tc.scheme || got.Profile != tc.profile || got.Container != tc.container ||
				got.Path != tc.path || got.Revision != tc.revision || got.Fragment != tc.fragment {
				t.Fatalf("AST mismatch:\n got=%+v\nwant=scheme:%q profile:%q container:%q path:%q rev:%q frag:%q",
					got, tc.scheme, tc.profile, tc.container, tc.path, tc.revision, tc.fragment)
			}
			if !reflect.DeepEqual(got.Query, tc.query) {
				t.Fatalf("Query mismatch: got=%v want=%v", got.Query, tc.query)
			}
			if got.Canonical() != tc.canonical {
				t.Fatalf("Canonical mismatch: got=%q want=%q", got.Canonical(), tc.canonical)
			}
			if got.Redact() != tc.redacted {
				t.Fatalf("Redact mismatch: got=%q want=%q", got.Redact(), tc.redacted)
			}
			parent, base, pErr := got.Parent()
			if pErr != nil {
				t.Fatalf("Parent() unexpected error: %v", pErr)
			}
			if parent != tc.parent || base != tc.basename {
				t.Fatalf("Parent mismatch: got=(%q, %q) want=(%q, %q)", parent, base, tc.parent, tc.basename)
			}
			reparsed, rErr := ParseResourceURI(got.Canonical())
			if rErr != nil {
				t.Fatalf("re-parse canonical %q failed: %v", got.Canonical(), rErr)
			}
			if reparsed.Canonical() != got.Canonical() {
				t.Fatalf("Canonical not idempotent: %q != %q", reparsed.Canonical(), got.Canonical())
			}
		})
	}
}

func TestResourceURIGoldenInvalidVectorsN01ToN40(t *testing.T) {
	cases := []struct {
		id      string
		input   string
		wantErr error
	}{
		{"N01_empty_uri", "", ErrInvalidURI},
		{"N02_missing_scheme", "/etc/passwd", ErrUnsupportedScheme},
		{"N03_vendor_scheme_amazons3", "amazons3://render-out/frame.exr", ErrUnsupportedScheme},
		{"N04_vendor_region_scheme_bce_bj_s3", "bce-bj-s3://vfx-data/smoke.vdb", ErrUnsupportedScheme},
		{"N05_vendor_scheme_aliyuns3", "aliyuns3://renders/a.exr", ErrUnsupportedScheme},
		{"N06_embedded_password_gdrive", "gdrive://archive_a:supersecret@workspace/work/seg.mp4", ErrEmbeddedCredentials},
		{"N07_embedded_colon_secret_profile", "gdrive://:secret@archive_a/workspace/work/seg.mp4", ErrEmbeddedCredentials},
		{"N08_embedded_password_s3", "s3://ak:sk@render-out/frame.exr", ErrEmbeddedCredentials},
		{"N09_email_in_profile", "gdrive://@user.name@gmail.com/workspace/a.exr", ErrInvalidProfile},
		{"N10_dot_in_profile", "s3://@bad.profile/bucket/a.exr", ErrInvalidProfile},
		{"N11_uppercase_in_profile", "s3://@ProdProfile/bucket/a.exr", ErrInvalidProfile},
		{"N12_empty_profile", "s3://@/bucket/a.exr", ErrInvalidProfile},
		{"N13_profile_not_allowed_on_file", "file://@local/data/a.exr", ErrProfileNotAllowed},
		{"N14_profile_not_allowed_on_https", "https://@prod/cdn.example.com/a.exr", ErrProfileNotAllowed},
		{"N15_path_traversal_dotdot", "gdrive://@alice/workspace/../secret/file.exr", ErrPathTraversal},
		{"N16_path_backslash", "s3://@bce-bj/bucket/a\\b.exr", ErrPathTraversal},
		{"N17_fragment_traversal_dotdot", "s3://@bce-bj/packs/sponza.tar.zst#/textures/../../etc/passwd", ErrPathTraversal},
		{"N18_fragment_missing_leading_slash", "vault://assets/hero_mech#meshes/body", ErrInvalidFragment},
		{"N19_encoded_traversal_percent2e", "vault://assets/%2e%2e/secret", ErrEncodedTraversal},
		{"N20_double_encoded_traversal_percent252e", "s3://@bce-bj/bucket/%252e%252e/secret", ErrEncodedTraversal},
		{"N21_control_char_nul", "gdrive://@alice/workspace/a\x00b.exr", ErrControlChar},
		{"N22_control_char_newline", "s3://@bce-bj/bucket/a\nb.exr", ErrControlChar},
		{"N23_uri_sql_expression_lt", "vault://assets/hero_mech?lod<2", ErrInvalidSelector},
		{"N24_uri_sql_boolean_or", "vault://assets/hero_mech?lod=1||lod=2", ErrInvalidSelector},
		{"N25_empty_selector_key", "vault://assets/hero_mech?=1", ErrInvalidSelector},
		{"N26_s3_missing_bucket", "s3://@bce-bj/", ErrMissingContainer},
		{"N27_file_remote_host_rejected", "file://192.168.1.10/share/a.exr", ErrInvalidContainer},
		{"N28_rclone_scheme_rejected", "rclone://gdrive:workspace/a.exr", ErrUnsupportedScheme},
		{"N29_vendor_scheme_r2_s3", "r2-s3://bucket/a.exr", ErrUnsupportedScheme},
		{"N30_vendor_scheme_minio_s3", "minio-s3://bucket/a.exr", ErrUnsupportedScheme},
		{"N31_vendor_scheme_aliyun_oss_s3", "aliyun-oss-s3://bucket/a.exr", ErrUnsupportedScheme},
		{"N32_profile_not_allowed_on_assets", "assets://@prod/props/a.glb", ErrProfileNotAllowed},
		{"N33_empty_revision_suffix", "vault://assets/hero_mech@", ErrInvalidURI},
		{"N34_encoded_slash_in_fragment", "vault://assets/pack.zip#/textures/..%2fsecret.exr", ErrEncodedTraversal},
		{"N35_missing_share_on_smb", "smb://@nas-bj/", ErrMissingContainer},
		{"N36_invalid_selector_value_space", "vault://assets/hero_mech?lod=bad value", ErrInvalidSelector},
		{"N37_profile_prefix_embedded_credentials", "s3://@prod/user:secret@bucket/obj.exr", ErrEmbeddedCredentials},
		{"N38_triple_encoded_traversal", "vault://assets/%25252e%25252e/secret.usd", ErrEncodedTraversal},
		{"N39_no_slash_userinfo_authority", "s3://user@bucket", ErrEmbeddedCredentials},
		{"N40_encoded_traversal_in_non_passthrough_query", "vault://assets/hero_mech?variant=..%2fsecret", ErrEncodedTraversal},
	}

	if len(cases) != 40 {
		t.Fatalf("expected 40 invalid golden vectors, got %d", len(cases))
	}

	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			err := ValidateResourceURI(tc.input)
			if err == nil {
				t.Fatalf("ValidateResourceURI(%q) expected error %v, got nil", tc.input, tc.wantErr)
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("ValidateResourceURI(%q) error mismatch: got %v, want %v", tc.input, err, tc.wantErr)
			}
		})
	}
}

func TestResourceURI_EmbeddedCredentialsNeverEchoedInError(t *testing.T) {
	cases := []struct {
		uri    string
		secret string
	}{
		{"https://ghp_secret@host.example.com/path/asset.exr", "ghp_secret"},
		{"s3://@prod/user:topsecret@bucket/obj.exr", "topsecret"},
		{"s3://ak_leak:sk_leak@bucket/obj.exr", "sk_leak"},
	}
	for _, tc := range cases {
		_, err := ParseResourceURI(tc.uri)
		if !errors.Is(err, ErrEmbeddedCredentials) {
			t.Fatalf("ParseResourceURI(%q) err=%v, want ErrEmbeddedCredentials", tc.uri, err)
		}
		if strings.Contains(err.Error(), tc.secret) {
			t.Fatalf("ParseResourceURI(%q) leaked secret %q in error: %v", tc.uri, tc.secret, err)
		}
	}
}
