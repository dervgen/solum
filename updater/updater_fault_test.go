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
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func buildSignedTestFixture(t *testing.T, payload []byte, mutate func(*UpdateManifest)) (ed25519.PublicKey, *httptest.Server) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	sum := sha256.Sum256(payload)
	sumHex := hex.EncodeToString(sum[:])

	var manifestBytes []byte
	var sigB64 string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/manifest.json":
			_, _ = w.Write(manifestBytes)
		case "/manifest.json.sig":
			_, _ = w.Write([]byte(sigB64))
		case "/agent.bin":
			_, _ = w.Write(payload)
		default:
			http.NotFound(w, r)
		}
	}))

	m := UpdateManifest{
		SchemaVersion: 2,
		Track:         "stable",
		Seq:           20,
		Version:       "v2.1.0",
		ReleasedAt:    time.Now().UTC().Add(-time.Minute).Truncate(time.Second),
		ExpiresAt:     time.Now().UTC().Add(24 * time.Hour).Truncate(time.Second),
		Artifacts: []UpdateArtifact{{
			OS:     runtime.GOOS,
			Arch:   runtime.GOARCH,
			URL:    srv.URL + "/agent.bin",
			SHA256: sumHex,
			Size:   int64(len(payload)),
		}},
	}
	if mutate != nil {
		mutate(&m)
	}
	manifestBytes, err = json.Marshal(m)
	if err != nil {
		srv.Close()
		t.Fatalf("marshal manifest: %v", err)
	}
	sigB64 = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, manifestBytes))
	return pub, srv
}

func TestSelfUpdateFaultInjection(t *testing.T) {
	original := []byte("original-stable-binary-v1")
	payload := []byte("replacement-binary-v2.1.0")

	t.Run("rejects_wrong_signing_key_and_preserves_binary", func(t *testing.T) {
		_, srv := buildSignedTestFixture(t, payload, nil)
		defer srv.Close()
		otherPub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}
		tmp := t.TempDir()
		target := filepath.Join(tmp, "bin")
		if err := os.WriteFile(target, original, 0o700); err != nil {
			t.Fatalf("write target: %v", err)
		}
		if _, err := RunSelfUpdate(context.Background(), UpdateOptions{
			Track:             "stable",
			CurrentVersion:    "v1.0.0",
			ManifestURL:       srv.URL + "/manifest.json",
			TrustedPubKeys:    []ed25519.PublicKey{otherPub},
			TargetPath:        target,
			StateDir:          filepath.Join(tmp, "state"),
			AllowLoopbackHTTP: true,
			HTTPClient:        srv.Client(),
			DiskFreeFn:        func(string) (uint64, error) { return 2 << 30, nil },
		}); err == nil {
			t.Fatal("expected signature verification failure with untrusted key")
		}
		got, _ := os.ReadFile(target)
		if !bytes.Equal(got, original) {
			t.Fatalf("binary modified on bad signature: got=%q", string(got))
		}
	})

	t.Run("rejects_expired_manifest", func(t *testing.T) {
		pub, srv := buildSignedTestFixture(t, payload, func(m *UpdateManifest) {
			m.ExpiresAt = time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
		})
		defer srv.Close()
		tmp := t.TempDir()
		target := filepath.Join(tmp, "bin")
		if err := os.WriteFile(target, original, 0o700); err != nil {
			t.Fatalf("write target: %v", err)
		}
		if _, err := RunSelfUpdate(context.Background(), UpdateOptions{
			Track:             "stable",
			CurrentVersion:    "v1.0.0",
			ManifestURL:       srv.URL + "/manifest.json",
			TrustedPubKeys:    []ed25519.PublicKey{pub},
			TargetPath:        target,
			StateDir:          filepath.Join(tmp, "state"),
			AllowLoopbackHTTP: true,
			HTTPClient:        srv.Client(),
			DiskFreeFn:        func(string) (uint64, error) { return 2 << 30, nil },
		}); err == nil {
			t.Fatal("expected expired manifest rejection")
		}
	})

	t.Run("rejects_track_mismatch", func(t *testing.T) {
		pub, srv := buildSignedTestFixture(t, payload, func(m *UpdateManifest) {
			m.Track = "canary"
		})
		defer srv.Close()
		tmp := t.TempDir()
		target := filepath.Join(tmp, "bin")
		if err := os.WriteFile(target, original, 0o700); err != nil {
			t.Fatalf("write target: %v", err)
		}
		if _, err := RunSelfUpdate(context.Background(), UpdateOptions{
			Track:             "stable",
			CurrentVersion:    "v1.0.0",
			ManifestURL:       srv.URL + "/manifest.json",
			TrustedPubKeys:    []ed25519.PublicKey{pub},
			TargetPath:        target,
			StateDir:          filepath.Join(tmp, "state"),
			AllowLoopbackHTTP: true,
			HTTPClient:        srv.Client(),
			DiskFreeFn:        func(string) (uint64, error) { return 2 << 30, nil },
		}); err == nil {
			t.Fatal("expected track mismatch rejection")
		}
	})

	t.Run("rejects_sha256_mismatch_and_preserves_binary", func(t *testing.T) {
		pub, srv := buildSignedTestFixture(t, payload, func(m *UpdateManifest) {
			m.Artifacts[0].SHA256 = "0000000000000000000000000000000000000000000000000000000000000000"
		})
		defer srv.Close()
		tmp := t.TempDir()
		target := filepath.Join(tmp, "bin")
		if err := os.WriteFile(target, original, 0o700); err != nil {
			t.Fatalf("write target: %v", err)
		}
		if _, err := RunSelfUpdate(context.Background(), UpdateOptions{
			Track:             "stable",
			CurrentVersion:    "v1.0.0",
			ManifestURL:       srv.URL + "/manifest.json",
			TrustedPubKeys:    []ed25519.PublicKey{pub},
			TargetPath:        target,
			StateDir:          filepath.Join(tmp, "state"),
			AllowLoopbackHTTP: true,
			HTTPClient:        srv.Client(),
			DiskFreeFn:        func(string) (uint64, error) { return 2 << 30, nil },
		}); err == nil {
			t.Fatal("expected sha256 mismatch error")
		}
		got, _ := os.ReadFile(target)
		if !bytes.Equal(got, original) {
			t.Fatalf("binary modified on sha256 mismatch: got=%q", string(got))
		}
	})

	t.Run("defers_on_insufficient_disk_space_and_preserves_binary", func(t *testing.T) {
		pub, srv := buildSignedTestFixture(t, payload, nil)
		defer srv.Close()
		tmp := t.TempDir()
		target := filepath.Join(tmp, "bin")
		if err := os.WriteFile(target, original, 0o700); err != nil {
			t.Fatalf("write target: %v", err)
		}
		res, err := RunSelfUpdate(context.Background(), UpdateOptions{
			Track:             "stable",
			CurrentVersion:    "v1.0.0",
			ManifestURL:       srv.URL + "/manifest.json",
			TrustedPubKeys:    []ed25519.PublicKey{pub},
			TargetPath:        target,
			StateDir:          filepath.Join(tmp, "state"),
			AllowLoopbackHTTP: true,
			HTTPClient:        srv.Client(),
			DiskFreeFn:        func(string) (uint64, error) { return 16, nil },
		})
		if err != nil {
			t.Fatalf("unexpected error on low disk space deferral: %v", err)
		}
		if res.Applied || res.Status != "deferred_disk_low" {
			t.Fatalf("expected deferred_disk_low without applying, got applied=%v status=%q", res.Applied, res.Status)
		}
		got, _ := os.ReadFile(target)
		if !bytes.Equal(got, original) {
			t.Fatalf("binary modified on low disk space: got=%q", string(got))
		}
	})

	t.Run("selfcheck_failure_preserves_original_binary", func(t *testing.T) {
		pub, srv := buildSignedTestFixture(t, payload, nil)
		defer srv.Close()
		tmp := t.TempDir()
		target := filepath.Join(tmp, "bin")
		if err := os.WriteFile(target, original, 0o700); err != nil {
			t.Fatalf("write target: %v", err)
		}
		if _, err := RunSelfUpdate(context.Background(), UpdateOptions{
			Track:             "stable",
			CurrentVersion:    "v1.0.0",
			ManifestURL:       srv.URL + "/manifest.json",
			TrustedPubKeys:    []ed25519.PublicKey{pub},
			TargetPath:        target,
			StateDir:          filepath.Join(tmp, "state"),
			KeepBackup:        true,
			AllowLoopbackHTTP: true,
			HTTPClient:        srv.Client(),
			SelfCheck:         func(context.Context, string, string) error { return errors.New("simulated startup self-check crash") },
			DiskFreeFn:        func(string) (uint64, error) { return 2 << 30, nil },
		}); err == nil {
			t.Fatal("expected SelfCheck failure error")
		}
		got, _ := os.ReadFile(target)
		if !bytes.Equal(got, original) {
			t.Fatalf("binary not preserved after SelfCheck failure: got=%q", string(got))
		}
	})
}
