package gitx

import "testing"

func TestIsProtectedGitConfigKVBlocksIncludeAndGPGAndDiff(t *testing.T) {
	t.Parallel()

	for _, kv := range []string{
		"include.path=/tmp/evil.gitconfig",
		"includeIf.gitdir:/tmp/.path=/tmp/evil.gitconfig",
		"gpg.program=/tmp/pwn",
		"gpg.ssh.program=/tmp/pwn",
		"diff.foo.textconv=/tmp/pwn",
		"merge.foo.driver=/tmp/pwn",
		"sequence.editor=/tmp/pwn",
	} {
		if !isProtectedGitConfigKV(kv, true) {
			t.Fatalf("expected %q to be blocked as protected git config", kv)
		}
	}
}
