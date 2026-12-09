// Package repoguard holds repository-wide source checks that golangci-lint
// cannot express. It contains tests only.
package repoguard

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// enabledLinters reads the linters this repository's golangci-lint runs.
func enabledLinters(t *testing.T, root string) []string {
	t.Helper()
	raw, err := fs.ReadFile(os.DirFS(root), ".golangci.yml")
	if err != nil {
		t.Fatalf("reading .golangci.yml: %v", err)
	}
	var cfg struct {
		Linters struct {
			Enable []string `yaml:"enable"`
		} `yaml:"linters"`
	}
	if err := yaml.Unmarshal(raw, &cfg); err != nil || len(cfg.Linters.Enable) == 0 {
		t.Fatalf("parsing linters.enable from .golangci.yml: %v", err)
	}
	return cfg.Linters.Enable
}

// #435 — nolintlint reports a directive that suppresses nothing for an enabled
// linter, but it cannot judge a directive for a linter that is not running
// (for example //nolint:gosec or //nolint:revive here). Such a directive is
// dead weight and hides intent, so it fails this check. Intentional gosec
// exceptions use `#nosec <rule> — <reason>` instead (see AGENTS.md).
func TestNolintDirectivesNameEnabledLinters(t *testing.T) {
	root := filepath.Join("..", "..")
	enabled := enabledLinters(t, root)
	directive := regexp.MustCompile(`//\s*nolint:([A-Za-z0-9_,-]+)`)
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "vendor":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "nolint_test.go") {
			return nil
		}
		src, err := fs.ReadFile(os.DirFS(root), filepath.ToSlash(strings.TrimPrefix(path, root+string(filepath.Separator))))
		if err != nil {
			return err
		}
		for i, line := range strings.Split(string(src), "\n") {
			for _, m := range directive.FindAllStringSubmatch(line, -1) {
				for _, name := range strings.Split(m[1], ",") {
					if !slices.Contains(enabled, name) {
						t.Errorf("%s:%d: %q names linter %q, which is not enabled in .golangci.yml; remove it or use `#nosec <rule> — <reason>` for gosec", path, i+1, strings.TrimSpace(m[0]), name)
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
