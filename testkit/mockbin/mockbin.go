// Package mockbin provides cross-platform (Windows/macOS/Linux and Bazel sandbox)
// pure-Go fake native CLI binaries via the TestHelperProcess self-reexec pattern,
// eliminating brittle POSIX-only #!/bin/sh test shims.
package mockbin

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// DefaultEnvKey is the environment variable used by WriteJSONSpec and MaybeRun
// to pass the serialized JSON spec path to the re-executed TestHelperProcess.
const DefaultEnvKey = "DERVGEN_MOCKBIN_SPEC"

const defaultHelperPattern = "^TestHelperProcess$"

// WriteLauncher emits a thin cross-platform executable launcher (a 2-line .cmd
// wrapper on Windows, a 2-line POSIX sh exec wrapper on Unix) in dir that
// re-executes the current Go test binary with -test.run=^TestHelperProcess$
// while setting envKey=specPath.
//
// All mock behavior stays in pure Go inside the caller's TestHelperProcess, so
// tests run identically on Windows, macOS, and Linux without shell logic.
func WriteLauncher(t *testing.T, dir, name, envKey, specPath string) string {
	t.Helper()
	if strings.TrimSpace(name) == "" {
		t.Fatal("mockbin: launcher name must not be empty")
	}
	if strings.TrimSpace(envKey) == "" {
		envKey = DefaultEnvKey
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("mockbin: resolve test executable: %v", err)
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatalf("mockbin: mkdir %s: %v", dir, err)
	}

	if runtime.GOOS == "windows" {
		binPath := filepath.Join(dir, name+".cmd")
		body := "@echo off\r\n" +
			"set \"" + envKey + "=" + specPath + "\"\r\n" +
			"\"" + exe + "\" \"-test.run=" + defaultHelperPattern + "\" -- %*\r\n"
		//nolint:gosec // G306: executable permission is required for test launcher script
		if err := os.WriteFile(binPath, []byte(body), 0o700); err != nil {
			t.Fatalf("mockbin: write windows launcher %s: %v", binPath, err)
		}
		return binPath
	}

	binPath := filepath.Join(dir, name)
	escSpec := strings.ReplaceAll(specPath, "'", "'\\''")
	escExe := strings.ReplaceAll(exe, "'", "'\\''")
	body := fmt.Sprintf(
		"#!/bin/sh\n%s='%s' exec '%s' -test.run='%s' -- \"$@\"\n",
		envKey, escSpec, escExe, defaultHelperPattern,
	)
	//nolint:gosec // G306: executable permission is required for test launcher script
	if err := os.WriteFile(binPath, []byte(body), 0o700); err != nil {
		t.Fatalf("mockbin: write unix launcher %s: %v", binPath, err)
	}
	return binPath
}

// WriteJSONSpec marshals spec as JSON into dir/<name>.mockspec.json and emits a
// cross-platform launcher wired to DefaultEnvKey.
func WriteJSONSpec[T any](t *testing.T, dir, name string, spec T) string {
	t.Helper()
	return WriteJSONSpecWithEnv(t, dir, name, DefaultEnvKey, spec)
}

// WriteJSONSpecWithEnv marshals spec as JSON into dir/<name>.mockspec.json and
// emits a cross-platform launcher wired to envKey.
func WriteJSONSpecWithEnv[T any](t *testing.T, dir, name, envKey string, spec T) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatalf("mockbin: mkdir %s: %v", dir, err)
	}
	raw, err := json.Marshal(spec)
	if err != nil {
		t.Fatalf("mockbin: marshal spec: %v", err)
	}
	specPath := filepath.Join(dir, name+".mockspec.json")
	if err := os.WriteFile(specPath, raw, 0o600); err != nil {
		t.Fatalf("mockbin: write spec %s: %v", specPath, err)
	}
	return WriteLauncher(t, dir, name, envKey, specPath)
}

// MaybeRun executes handler and terminates the helper process with its return
// code when DefaultEnvKey is set in the environment. When invoked as a normal
// Go test (env unset), MaybeRun returns immediately without side effects.
func MaybeRun[T any](handler func(spec T, args []string) int) {
	MaybeRunWithEnv(DefaultEnvKey, handler)
}

// MaybeRunWithEnv is like MaybeRun but reads the spec file path from envKey.
func MaybeRunWithEnv[T any](envKey string, handler func(spec T, args []string) int) {
	if strings.TrimSpace(envKey) == "" {
		envKey = DefaultEnvKey
	}
	specPath := strings.TrimSpace(os.Getenv(envKey))
	if specPath == "" {
		return
	}
	//nolint:gosec // G304: specPath is created by WriteJSONSpecWithEnv inside t.TempDir
	raw, err := os.ReadFile(specPath)
	if err != nil {
		writeErrLine("mockbin: read spec: " + err.Error())
		os.Exit(2)
	}
	var spec T
	if err := json.Unmarshal(raw, &spec); err != nil {
		writeErrLine("mockbin: unmarshal spec: " + err.Error())
		os.Exit(2)
	}
	os.Exit(handler(spec, ArgsAfterSeparator(os.Args)))
}

// ArgsAfterSeparator returns the arguments following the first "--" token in argv.
func ArgsAfterSeparator(argv []string) []string {
	for i, arg := range argv {
		if arg == "--" {
			return argv[i+1:]
		}
	}
	return nil
}

// FlagValue returns the value associated with a "--flag val" or "--flag=val"
// argument, or the empty string when absent.
func FlagValue(args []string, name string) string {
	prefix := name + "="
	for i := range args {
		if args[i] == name && i+1 < len(args) {
			return args[i+1]
		}
		if strings.HasPrefix(args[i], prefix) {
			return strings.TrimPrefix(args[i], prefix)
		}
	}
	return ""
}

// HasFlag reports whether args contains name as a standalone flag or "--name=..." prefix.
func HasFlag(args []string, name string) bool {
	prefix := name + "="
	for _, arg := range args {
		if arg == name || strings.HasPrefix(arg, prefix) {
			return true
		}
	}
	return false
}

func writeErrLine(msg string) {
	if _, err := os.Stderr.WriteString(msg + "\n"); err != nil {
		return
	}
}
