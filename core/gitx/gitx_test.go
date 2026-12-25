package gitx

import (
	"context"
	"os"
	"runtime"
	"strings"
	"testing"
)

func TestSafeBaseArgsAndIsSafeRef(t *testing.T) {
	args := SafeBaseArgs()
	if len(args) < 2 || args[len(args)-1] != "core.pager=cat" {
		t.Fatalf("unexpected SafeBaseArgs: %v", args)
	}
	if !IsSafeRef("origin/main") || !IsSafeRef("HEAD~1") {
		t.Fatalf("expected valid refs to pass")
	}
	for _, bad := range []string{"", "-flag", "a..b", "HEAD@{0}", "bad ref"} {
		if IsSafeRef(bad) {
			t.Fatalf("expected IsSafeRef(%q) = false", bad)
		}
	}
	for _, good := range []string{"main", "feat/fix-1", "release/v1.0.0"} {
		if !IsSafeBranchName(good) {
			t.Fatalf("expected IsSafeBranchName(%q) = true", good)
		}
	}
	for _, bad := range []string{"", "HEAD", "-x", "/main", "main/", "a//b", "a..b", "a.lock", "a/.hidden", "a.", "HEAD~1", "main^", "a{b}", "a@{0}", "bad branch"} {
		if IsSafeBranchName(bad) {
			t.Fatalf("expected IsSafeBranchName(%q) = false", bad)
		}
	}
}

func TestCappedBufferAndOverflowCallback(t *testing.T) {
	called := 0
	buf := &CappedBuffer{
		Limit: 5,
		OnOverflow: func() {
			called++
		},
	}
	if _, err := buf.Write([]byte("abc")); err != nil {
		t.Fatal(err)
	}
	if buf.Overflowed() || called != 0 {
		t.Fatalf("unexpected overflow before limit")
	}
	// Exact boundary write does not overflow.
	if _, err := buf.Write([]byte("de")); err != nil {
		t.Fatal(err)
	}
	if buf.Overflowed() || called != 0 || buf.String() != "abcde" {
		t.Fatalf("boundary mismatch: overflow=%v called=%d got=%q", buf.Overflowed(), called, buf.String())
	}
	if _, err := buf.Write([]byte("fg")); err != nil {
		t.Fatal(err)
	}
	if !buf.Overflowed() || called != 1 || buf.String() != "abcde" {
		t.Fatalf("overflow mismatch: overflow=%v called=%d got=%q", buf.Overflowed(), called, buf.String())
	}
	if _, err := buf.Write([]byte("hi")); err != nil {
		t.Fatal(err)
	}
	if called != 1 {
		t.Fatalf("expected OnOverflow once, got %d", called)
	}
}

func TestRunRespectsLimits(t *testing.T) {
	res, err := Run(context.Background(), Options{StdoutLimit: 4, StderrLimit: 1024}, "version")
	if err != nil {
		t.Fatalf("Run(git version) failed: %v", err)
	}
	if !res.Truncated || len(res.Stdout) != 4 || !strings.HasPrefix(res.Stdout, "git ") {
		t.Fatalf("unexpected truncated result: %+v", res)
	}

	resCancel, _ := Run(context.Background(), Options{StdoutLimit: 4, StderrLimit: 1024, CancelOnOverflow: true}, "version")
	if !resCancel.Truncated || len(resCancel.Stdout) != 4 {
		t.Fatalf("unexpected CancelOnOverflow result: %+v", resCancel)
	}
}

func TestRunSurvivesDeletedWorkingDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not allow removing the active working directory")
	}
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatalf("os.Getwd: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chdir(origWD)
	})
	ephemeral := t.TempDir()
	if err := os.Chdir(ephemeral); err != nil {
		t.Fatalf("os.Chdir: %v", err)
	}
	if err := os.RemoveAll(ephemeral); err != nil {
		t.Fatalf("os.RemoveAll: %v", err)
	}
	res, err := Run(context.Background(), Options{StdoutLimit: 1024, StderrLimit: 1024}, "version")
	if err != nil {
		t.Fatalf("Run(git version) in deleted cwd failed: %v", err)
	}
	if !strings.HasPrefix(res.Stdout, "git version") {
		t.Fatalf("unexpected stdout: %q", res.Stdout)
	}
}
