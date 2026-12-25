package updater

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestSignedManifestVerifyAndAtomicSelfUpdate(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	binPayload := []byte("#!/bin/sh\necho v2.0.0\n")
	sum := sha256.Sum256(binPayload)
	sumHex := hex.EncodeToString(sum[:])

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/manifest.json":
			m := UpdateManifest{
				SchemaVersion: 2,
				Track:         "stable",
				Seq:           10,
				Version:       "v2.0.0",
				ReleasedAt:    time.Now().UTC().Add(-time.Minute),
				ExpiresAt:     time.Now().UTC().Add(24 * time.Hour),
				Artifacts: []UpdateArtifact{{
					OS:     runtime.GOOS,
					Arch:   runtime.GOARCH,
					URL:    srv.URL + "/agent.bin",
					SHA256: sumHex,
					Size:   int64(len(binPayload)),
				}},
			}
			raw, _ := json.Marshal(m)
			_, _ = w.Write(raw)
		case "/manifest.json.sig":
			m := UpdateManifest{
				SchemaVersion: 2,
				Track:         "stable",
				Seq:           10,
				Version:       "v2.0.0",
				ReleasedAt:    time.Now().UTC().Add(-time.Minute),
				ExpiresAt:     time.Now().UTC().Add(24 * time.Hour),
				Artifacts: []UpdateArtifact{{
					OS:     runtime.GOOS,
					Arch:   runtime.GOARCH,
					URL:    srv.URL + "/agent.bin",
					SHA256: sumHex,
					Size:   int64(len(binPayload)),
				}},
			}
			raw, _ := json.Marshal(m)
			sig := ed25519.Sign(priv, raw)
			_, _ = w.Write([]byte(base64.StdEncoding.EncodeToString(sig)))
		case "/agent.bin":
			_, _ = w.Write(binPayload)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// Build a deterministic manifest + signature served identically across requests.
	manifest := UpdateManifest{
		SchemaVersion: 2,
		Track:         "stable",
		Seq:           10,
		Version:       "v2.0.0",
		ReleasedAt:    time.Now().UTC().Truncate(time.Second),
		ExpiresAt:     time.Now().UTC().Add(24 * time.Hour).Truncate(time.Second),
		Artifacts: []UpdateArtifact{{
			OS:     runtime.GOOS,
			Arch:   runtime.GOARCH,
			URL:    srv.URL + "/agent.bin",
			SHA256: sumHex,
			Size:   int64(len(binPayload)),
		}},
	}
	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	sigBytes := ed25519.Sign(priv, manifestBytes)
	sigB64 := base64.StdEncoding.EncodeToString(sigBytes)

	// Verify manifest directly (anti-rollback MinSeq check)
	if _, err := VerifyManifestWithPolicy(manifestBytes, []byte(sigB64), []ed25519.PublicKey{pub}, "stable", time.Now().UTC(), ManifestVerifyPolicy{Unattended: true, MinSeq: 5}); err != nil {
		t.Fatalf("VerifyManifestWithPolicy expected ok: %v", err)
	}
	if _, err := VerifyManifestWithPolicy(manifestBytes, []byte(sigB64), []ed25519.PublicKey{pub}, "stable", time.Now().UTC(), ManifestVerifyPolicy{Unattended: true, MinSeq: 11}); err == nil {
		t.Fatalf("expected rollback rejection when Seq < MinSeq")
	}

	// Deterministic HTTP server serving exact signed bytes
	detSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/manifest.json":
			_, _ = w.Write(manifestBytes)
		case "/manifest.json.sig":
			_, _ = w.Write([]byte(sigB64))
		case "/agent.bin":
			_, _ = w.Write(binPayload)
		default:
			http.NotFound(w, r)
		}
	}))
	defer detSrv.Close()

	// Re-sign manifest pointing to detSrv
	manifest.Artifacts[0].URL = detSrv.URL + "/agent.bin"
	manifestBytes, _ = json.Marshal(manifest)
	sigB64 = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, manifestBytes))

	tmpDir := t.TempDir()
	targetBin := filepath.Join(tmpDir, "solum-agent")
	if err := os.WriteFile(targetBin, []byte("old-binary"), 0o700); err != nil {
		t.Fatalf("write target: %v", err)
	}
	stateDir := filepath.Join(tmpDir, "state")

	res, err := RunSelfUpdate(context.Background(), UpdateOptions{
		Track:             "stable",
		CurrentVersion:    "v1.0.0",
		ManifestURL:       detSrv.URL + "/manifest.json",
		TrustedPubKeys:    []ed25519.PublicKey{pub},
		TargetPath:        targetBin,
		StateDir:          stateDir,
		KeepBackup:        true,
		AllowLoopbackHTTP: true,
		HTTPClient:        detSrv.Client(),
		SelfCheck:         func(context.Context, string, string) error { return nil },
		DiskFreeFn:        func(string) (uint64, error) { return 2 << 30, nil },
	})
	if err != nil {
		t.Fatalf("RunSelfUpdate: %v", err)
	}
	if !res.Applied || res.LatestVersion != "v2.0.0" {
		t.Fatalf("unexpected update result: %+v", res)
	}
	got, err := os.ReadFile(targetBin)
	if err != nil || !bytes.Equal(got, binPayload) {
		t.Fatalf("target binary not swapped: got=%q err=%v", string(got), err)
	}
}
