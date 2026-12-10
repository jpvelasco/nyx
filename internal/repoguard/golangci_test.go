package repoguard

import (
	"regexp"
	"testing"
)

// errcheck must cover _test.go files: a fixture write that fails otherwise
// surfaces only as a confusing downstream assertion (#462).
func TestErrcheckCoversTestFiles(t *testing.T) {
	cfg := string(readRepoFile(t, ".golangci.yml"))
	if regexp.MustCompile(`(?s)path:\s*_test\\\.go\s+linters:[^\n]*(\n\s+-\s*\w+)*?\n\s+-\s*errcheck`).MatchString(cfg) {
		t.Error(".golangci.yml excludes errcheck for _test.go; fix the findings instead of excluding them")
	}
	if !regexp.MustCompile(`(?m)^\s+- errcheck$`).MatchString(cfg) {
		t.Error(".golangci.yml no longer enables errcheck")
	}
}
