// Package ipc provides cross-platform local IPC listeners secured by OS peer
// credentials (SO_PEERCRED on Linux, LOCAL_PEERCRED on Darwin/FreeBSD, and
// owner-only DACL Named Pipes on Windows).
package ipc

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"runtime"
	"strings"
)

// DefaultLocalSocketPath returns a per-dataDir Unix domain socket path or
// Windows Named Pipe path for appName.
func DefaultLocalSocketPath(dataDir, appName string) string {
	dir := strings.TrimSpace(dataDir)
	name := strings.TrimSpace(appName)
	if name == "" {
		name = "solum-agent"
	}
	if runtime.GOOS == "windows" {
		sum := sha256.Sum256([]byte(strings.ToLower(filepath.Clean(dir))))
		return `\\.\pipe\` + name + "-" + hex.EncodeToString(sum[:8])
	}
	return filepath.Join(dir, "state", name+".sock")
}
