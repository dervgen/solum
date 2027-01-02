// Package mockbin provides cross-platform (Windows/macOS/Linux and Bazel sandbox)
// pure-Go fake native CLI binaries via the TestHelperProcess self-reexec pattern,
// eliminating brittle POSIX-only #!/bin/sh test shims.
package mockbin

import (
	"encoding/json"
	"errors"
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

// ValidateLauncherArgs checks that launcher name, environment variable key, and
// specPath are safe for shell/.cmd launcher generation without path traversal or
// command injection.
func ValidateLauncherArgs(name, envKey, specPath string) error {
	trimmedName := strings.TrimSpace(name)
	if trimmedName == "" {
		return errors.New("mockbin: launcher name must not be empty")
	}
	if strings.ContainsAny(trimmedName, `/\`) || strings.Contains(trimmedName, "..") || strings.ContainsAny(trimmedName, "\r\n\"'") {
		return fmt.Errorf("mockbin: launcher name %q contains forbidden path or quote characters", name)
	}
	if !isValidEnvKey(envKey) {
		return fmt.Errorf("mockbin: invalid environment key %q (must match [A-Za-z_][A-Za-z0-9_]*)", envKey)
	}
	if strings.ContainsAny(specPath, "\r\n\"") {
		return fmt.Errorf("mockbin: spec path %q contains forbidden newline or quote characters", specPath)
	}
	return nil
}

func isValidEnvKey(key string) bool {
	if key == "" {
		return false
	}
	for i := range len(key) {
		ch := key[i]
		isLetter := (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || ch == '_'
		isDigit := ch >= '0' && ch <= '9'
		if i == 0 && !isLetter {
			return false
		}
		if !isLetter && !isDigit {
			return false
		}
	}
	return true
}

// WriteLauncher emits a thin cross-platform executable launcher (a 2-line .cmd
// wrapper on Windows, a 2-line POSIX sh exec wrapper on Unix) in dir that
// re-executes the current Go test binary with -test.run=^TestHelperProcess$
// while setting envKey=specPath.
//
// All mock behavior stays in pure Go inside the caller's TestHelperProcess, so
// tests run identically on Windows, macOS, and Linux without shell logic.
// Note: on Windows, cmd.exe strips outer quotes when launching a .cmd file whose
// own directory contains spaces alongside quoted arguments; pass a space-free
// launcher dir (e.g. t.TempDir()) while specPath and CLI arguments may freely
// contain spaces.
func WriteLauncher(t *testing.T, dir, name, envKey, specPath string) string {
	t.Helper()
	if strings.TrimSpace(envKey) == "" {
		envKey = DefaultEnvKey
	}
	if err := ValidateLauncherArgs(name, envKey, specPath); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("mockbin: resolve test executable: %v", err)
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatalf("mockbin: mkdir %s: %v", dir, err)
	}

	if runtime.GOOS == "windows" {
		winName := name
		if !strings.HasSuffix(strings.ToLower(winName), ".cmd") {
			winName += ".cmd"
		}
		binPath := filepath.Join(dir, winName)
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
	if strings.TrimSpace(envKey) == "" {
		envKey = DefaultEnvKey
	}
	specPath := filepath.Join(dir, name+".mockspec.json")
	if err := ValidateLauncherArgs(name, envKey, specPath); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatalf("mockbin: mkdir %s: %v", dir, err)
	}
	raw, err := json.Marshal(spec)
	if err != nil {
		t.Fatalf("mockbin: marshal spec: %v", err)
	}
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
