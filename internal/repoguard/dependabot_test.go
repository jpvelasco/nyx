package repoguard

import (
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

type dependabotGroup struct {
	Patterns        []string `yaml:"patterns"`
	ExcludePatterns []string `yaml:"exclude-patterns"`
	UpdateTypes     []string `yaml:"update-types"`
}

type dependabotUpdate struct {
	Ecosystem   string                     `yaml:"package-ecosystem"`
	Directories []string                   `yaml:"directories"`
	Groups      map[string]dependabotGroup `yaml:"groups"`
}

func readRepoFile(t *testing.T, name string) []byte {
	t.Helper()
	b, err := fs.ReadFile(os.DirFS(filepath.Join("..", "..")), name)
	if err != nil {
		t.Fatalf("reading %s: %v", name, err)
	}
	return b
}

func dependabotUpdates(t *testing.T) map[string]dependabotUpdate {
	t.Helper()
	var cfg struct {
		Updates []dependabotUpdate `yaml:"updates"`
	}
	if err := yaml.Unmarshal(readRepoFile(t, ".github/dependabot.yml"), &cfg); err != nil {
		t.Fatal(err)
	}
	out := map[string]dependabotUpdate{}
	for _, u := range cfg.Updates {
		out[u.Ecosystem] = u
	}
	return out
}

// #441 — group names follow the cross-repo convention, majors are grouped only
// where the actions must move in lockstep, and OTel modules split from gomod.
func TestDependabotGroupConvention(t *testing.T) {
	ups := dependabotUpdates(t)
	actions, gomod := ups["github-actions"].Groups, ups["gomod"].Groups
	for _, name := range []string{"codeql-action", "artifact-actions", "actions"} {
		if _, ok := actions[name]; !ok {
			t.Errorf("github-actions group %q missing", name)
		}
	}
	for _, name := range []string{"otel", "gomod"} {
		if _, ok := gomod[name]; !ok {
			t.Errorf("gomod group %q missing", name)
		}
	}
	if _, ok := gomod["aws-sdk"]; ok {
		t.Error("aws-sdk group present but go.mod does not depend on the AWS SDK")
	}
	if got := ups["gomod"].Directories; !slices.Equal(got, []string{"/", "/tools"}) {
		t.Errorf("gomod directories = %v, want [/ /tools]", got)
	}
	for _, name := range []string{"codeql-action", "artifact-actions"} {
		if !slices.Contains(actions[name].UpdateTypes, "major") {
			t.Errorf("%s must group majors so lockstep actions move together", name)
		}
	}
	for name, g := range map[string]dependabotGroup{"actions": actions["actions"], "otel": gomod["otel"], "gomod": gomod["gomod"]} {
		if slices.Contains(g.UpdateTypes, "major") {
			t.Errorf("%s must leave majors ungrouped", name)
		}
	}
	if !slices.Contains(gomod["gomod"].ExcludePatterns, "go.opentelemetry.io/*") {
		t.Error("gomod catch-all must exclude the otel modules")
	}
}

// #441 — auto-merge is limited to patch/minor, refuses release/publish
// workflows, and never alters repository settings or rulesets itself.
func TestDependabotAutoMergeWorkflowGuards(t *testing.T) {
	wf := string(readRepoFile(t, ".github/workflows/dependabot-auto-merge.yml"))
	for _, want := range []string{
		"github.actor == 'dependabot[bot]'",
		"version-update:semver-patch",
		"version-update:semver-minor",
		".github/workflows/release.yml",
		"npm publish",
		"gh pr merge --auto --squash",
	} {
		if !strings.Contains(wf, want) {
			t.Errorf("auto-merge workflow must contain %q", want)
		}
	}
	for _, banned := range []string{"semver-major", "--admin", "gh api", "rulesets", "allow_auto_merge"} {
		if strings.Contains(wf, banned) {
			t.Errorf("auto-merge workflow must not contain %q", banned)
		}
	}
}
