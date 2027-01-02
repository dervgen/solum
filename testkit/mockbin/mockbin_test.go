package mockbin_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dervgen/solum/testkit/mockbin"
)

type echoSpec struct {
	Message  string `json:"message"`
	ExitCode int    `json:"exit_code"`
}

func TestHelperProcess(_ *testing.T) {
	mockbin.MaybeRun(func(spec echoSpec, args []string) int {
		outPath := mockbin.FlagValue(args, "--output")
		if outPath != "" {
			//nolint:gosec // G703: test helper writing into t.TempDir
			if err := os.WriteFile(filepath.Clean(outPath), []byte(spec.Message), 0o600); err != nil {
				if _, werr := os.Stderr.WriteString(err.Error() + "\n"); werr != nil {
					return 2
				}
				return 2
			}
		}
		line := spec.Message + "|" + strings.Join(args, ",") + "\n"
		if spec.ExitCode != 0 {
			if _, err := os.Stderr.WriteString(line); err != nil {
				return spec.ExitCode
			}
			return spec.ExitCode
		}
		if _, err := os.Stdout.WriteString(line); err != nil {
			return 2
		}
		return 0
	})
}

func TestWriteJSONSpecRoundTrip(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	outFile := filepath.Join(dir, "result.txt")

	bin := mockbin.WriteJSONSpec(t, dir, "fake_cli", echoSpec{
		Message:  "ok-payload",
		ExitCode: 0,
	})

	//nolint:gosec // G204: executing launcher created in t.TempDir
	cmd := exec.CommandContext(context.Background(), bin, "--mode=fast", "--output", outFile, "--json")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("run mock launcher: %v (stderr=%q)", err, stderr.String())
	}
	if !strings.Contains(stdout.String(), "ok-payload|--mode=fast,--output,") {
		t.Fatalf("unexpected stdout: %q", stdout.String())
	}
	//nolint:gosec // G304: reading output written inside t.TempDir
	got, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatalf("read output file: %v", err)
	}
	if string(got) != "ok-payload" {
		t.Fatalf("output file = %q, want %q", string(got), "ok-payload")
	}
}

func TestWriteJSONSpecNonZeroExit(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	bin := mockbin.WriteJSONSpec(t, dir, "fail_cli", echoSpec{
		Message:  "boom",
		ExitCode: 34,
	})

	//nolint:gosec // G204: executing launcher created in t.TempDir
	cmd := exec.CommandContext(context.Background(), bin, "--strict")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err == nil {
		t.Fatal("expected non-zero exit error, got nil")
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("expected *exec.ExitError, got %T: %v", err, err)
	}
	if exitErr.ExitCode() != 34 {
		t.Fatalf("exit code = %d, want 34 (stderr=%q)", exitErr.ExitCode(), stderr.String())
	}
	if !strings.Contains(stderr.String(), "boom|--strict") {
		t.Fatalf("unexpected stderr: %q", stderr.String())
	}
}

func TestArgHelpers(t *testing.T) {
	t.Parallel()
	argv := []string{"test.bin", "-test.run=^TestHelperProcess$", "--", "--width", "640", "--height=360", "--json"}
	args := mockbin.ArgsAfterSeparator(argv)
	if len(args) != 4 {
		t.Fatalf("ArgsAfterSeparator len = %d, want 4 (%v)", len(args), args)
	}
	if got := mockbin.FlagValue(args, "--width"); got != "640" {
		t.Fatalf("FlagValue(--width) = %q, want 640", got)
	}
	if got := mockbin.FlagValue(args, "--height"); got != "360" {
		t.Fatalf("FlagValue(--height) = %q, want 360", got)
	}
	if got := mockbin.FlagValue(args, "--missing"); got != "" {
		t.Fatalf("FlagValue(--missing) = %q, want empty", got)
	}
	if !mockbin.HasFlag(args, "--json") || !mockbin.HasFlag(args, "--height") || mockbin.HasFlag(args, "--nope") {
		t.Fatalf("HasFlag unexpected results for %v", args)
	}
}
