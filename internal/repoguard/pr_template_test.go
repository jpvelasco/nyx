package repoguard

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// #440 — a "tests pass locally" claim must mean the full suite ran on the
// commit that merges, not on an earlier head followed by scoped retests.
func TestPRTemplateRequiresFullRunOnFinalCommit(t *testing.T) {
	root := filepath.Join("..", "..")
	read := func(name string) string {
		t.Helper()
		b, err := fs.ReadFile(os.DirFS(root), name)
		if err != nil {
			t.Fatalf("reading %s: %v", name, err)
		}
		return string(b)
	}
	for name, wants := range map[string][]string{
		".github/PULL_REQUEST_TEMPLATE.md": {"go test -p 1 ./...", "final commit", "affected packages"},
		"AGENTS.md":                        {"go test -p 1 ./...", "final commit", "affected packages"},
	} {
		text := read(name)
		for _, want := range wants {
			if !strings.Contains(text, want) {
				t.Errorf("%s must say %q: a full local pass is only claimable on the final commit", name, want)
			}
		}
	}
	if strings.Contains(read(".github/PULL_REQUEST_TEMPLATE.md"), "- [ ] Tests pass locally\n") {
		t.Error("the bare \"Tests pass locally\" checkbox lets a stale run count; name the full-suite command and the final commit")
	}
}
