package worktree

import (
	"context"
	"testing"
)

func TestCreate_RejectsLeadingDashTargetDir(t *testing.T) {
	t.Parallel()

	_, err := Create(context.Background(), Spec{
		RepoDir:   t.TempDir(),
		TargetDir: "--upload-pack=evil",
		Branch:    "feat/test",
	})
	if err == nil {
		t.Fatal("expected leading-dash TargetDir to be rejected")
	}
}
