package gitx

import (
	"context"
	"strings"
	"testing"
)

func TestRunRejectsProtectedConfigOverrides(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name string
		opts Options
		args []string
	}{
		{
			name: "ConfigArgs hooksPath",
			opts: Options{ConfigArgs: []string{"-c", "core.hooksPath=/tmp/evil"}},
			args: []string{"--version"},
		},
		{
			name: "ConfigArgs attached -c",
			opts: Options{ConfigArgs: []string{"-ccore.fsmonitor=/tmp/evil"}},
			args: []string{"--version"},
		},
		{
			name: "ConfigArgs alias",
			opts: Options{ConfigArgs: []string{"-c", "alias.st=!id"}},
			args: []string{"--version"},
		},
		{
			name: "leading args -c",
			opts: Options{},
			args: []string{"-c", "protocol.ext.allow=always", "--version"},
		},
		{
			name: "args -C then -c hooksPath",
			opts: Options{},
			args: []string{"-C", "/tmp", "-c", "core.hooksPath=/evil", "status"},
		},
		{
			name: "args git-dir work-tree namespace then -c",
			opts: Options{},
			args: []string{"--git-dir", "/tmp/repo", "--work-tree", "/tmp/wt", "--namespace", "ns", "-c", "core.hooksPath=/evil", "status"},
		},
		{
			name: "subcommand clone -c sshCommand",
			opts: Options{},
			args: []string{"clone", "-c", "core.sshCommand=evil", "https://example.com/repo.git"},
		},
		{
			name: "subcommand clone attached -c sshCommand",
			opts: Options{},
			args: []string{"clone", "-ccore.sshCommand=evil", "https://example.com/repo.git"},
		},
		{
			name: "subcommand clone --config sshCommand",
			opts: Options{},
			args: []string{"clone", "--config", "core.sshCommand=evil", "https://example.com/repo.git"},
		},
		{
			name: "subcommand clone --config= hooksPath",
			opts: Options{},
			args: []string{"clone", "--config=core.hooksPath=/evil", "https://example.com/repo.git"},
		},
		{
			name: "diff -C followed directly by -c does not swallow -c",
			opts: Options{},
			args: []string{"diff", "-C", "-c", "core.hooksPath=/evil"},
		},
		{
			name: "config-env override",
			opts: Options{ConfigArgs: []string{"--config-env=core.sshCommand=EVIL"}},
			args: []string{"--version"},
		},
		{
			name: "config-env after -C",
			opts: Options{},
			args: []string{"-C", "/tmp", "--config-env", "core.sshCommand=EVIL", "status"},
		},
		{
			name: "ConfigArgs double-dash smuggling",
			opts: Options{ConfigArgs: []string{"--", "-c", "core.hooksPath=/evil"}},
			args: []string{"--version"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Run(ctx, tc.opts, tc.args...)
			if err == nil || !strings.Contains(err.Error(), "refusing protected git config override") {
				t.Fatalf("expected protected override rejection, got err=%v", err)
			}
		})
	}

	dangerousFlagCases := []struct {
		name string
		opts Options
		args []string
	}{
		{
			name: "global --exec-path=",
			args: []string{"--exec-path=/tmp/evil", "--version"},
		},
		{
			name: "global --exec-path bare",
			args: []string{"--exec-path", "--version"},
		},
		{
			name: "ConfigArgs --exec-path=",
			opts: Options{ConfigArgs: []string{"--exec-path=/tmp/evil"}},
			args: []string{"--version"},
		},
		{
			name: "clone --upload-pack=",
			args: []string{"clone", "--upload-pack=/tmp/evil", "https://example.com/repo.git"},
		},
		{
			name: "fetch --upload-pack separate",
			args: []string{"-C", "/tmp", "fetch", "--upload-pack", "/tmp/evil", "origin"},
		},
		{
			name: "push --receive-pack=",
			args: []string{"push", "--receive-pack=/tmp/evil", "origin", "main"},
		},
		{
			name: "push --receive-pack separate",
			args: []string{"push", "--receive-pack", "/tmp/evil", "origin", "main"},
		},
	}
	for _, tc := range dangerousFlagCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Run(ctx, tc.opts, tc.args...)
			if err == nil || !strings.Contains(err.Error(), "refusing dangerous git flag") {
				t.Fatalf("expected dangerous flag rejection, got err=%v", err)
			}
		})
	}

	// Arguments after -- in args are positional pathspecs, not flags.
	if err := validateGitConfigFlags([]string{"status", "--", "-c", "core.hooksPath=/evil", "--upload-pack=/evil"}, true); err != nil {
		t.Fatalf("expected args after -- to be ignored as positional pathspecs, got %v", err)
	}

	// Benign config override must still succeed.
	res, err := Run(ctx, Options{ConfigArgs: []string{"-c", "user.name=SolumTest"}}, "--version")
	if err != nil || !strings.Contains(strings.ToLower(res.Stdout), "git version") {
		t.Fatalf("expected benign ConfigArgs to succeed, got stdout=%q err=%v", res.Stdout, err)
	}

	// Passing SafeBaseArgs() explicitly into ConfigArgs remains backward-compatible.
	res, err = Run(ctx, Options{ConfigArgs: SafeBaseArgs()}, "--version")
	if err != nil || !strings.Contains(strings.ToLower(res.Stdout), "git version") {
		t.Fatalf("expected SafeBaseArgs() in ConfigArgs to succeed, got stdout=%q err=%v", res.Stdout, err)
	}

	// Raw protocol.file.allow=always in ConfigArgs is rejected, while explicit AllowLocalFileProtocol succeeds.
	if _, err := Run(ctx, Options{ConfigArgs: []string{"-c", "protocol.file.allow=always"}}, "--version"); err == nil {
		t.Fatal("expected raw protocol.file.allow=always in ConfigArgs to be rejected")
	}
	res, err = Run(ctx, Options{Dir: t.TempDir(), AllowLocalFileProtocol: true}, "config", "--get", "protocol.file.allow")
	if err != nil || strings.TrimSpace(res.Stdout) != "always" {
		t.Fatalf("expected AllowLocalFileProtocol=true to set protocol.file.allow=always, got stdout=%q err=%v", res.Stdout, err)
	}
}
