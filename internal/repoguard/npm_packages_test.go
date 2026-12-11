package repoguard

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

type npmManifest struct {
	Name            string            `json:"name"`
	Scripts         map[string]string `json:"scripts"`
	Files           []string          `json:"files"`
	OS              []string          `json:"os"`
	CPU             []string          `json:"cpu"`
	OptionalDeps    map[string]string `json:"optionalDependencies"`
	BinaryChecksums json.RawMessage   `json:"binaryChecksums"`
}

func readNpmManifest(t *testing.T, name string) npmManifest {
	t.Helper()
	var m npmManifest
	if err := json.Unmarshal(readRepoFile(t, name), &m); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return m
}

// #434 — binaries ship as per-platform optional dependencies; the launcher
// has no install-time download or archive extraction path.
func TestNpmLauncherShipsPlatformPackagesOnly(t *testing.T) {
	m := readNpmManifest(t, "npm/package.json")
	for _, hook := range []string{"preinstall", "install", "postinstall"} {
		if _, ok := m.Scripts[hook]; ok {
			t.Errorf("npm/package.json declares a %s script; binaries must come from optionalDependencies", hook)
		}
	}
	if m.BinaryChecksums != nil {
		t.Error("npm/package.json carries binaryChecksums; npm integrity covers platform packages")
	}
	if !slices.Equal(m.Files, []string{"README.md", "run.js"}) {
		t.Errorf("launcher files = %v, want only README.md and run.js", m.Files)
	}
	if _, err := os.Stat(filepath.Join("..", "..", "npm", "install.js")); err == nil {
		t.Error("npm/install.js exists; the install-time download/extraction path must not return")
	}

	dirs, err := os.ReadDir(filepath.Join("..", "..", "npm", "packages"))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, d := range dirs {
		names = append(names, d.Name())
		p := readNpmManifest(t, "npm/packages/"+d.Name()+"/package.json")
		if p.Name != d.Name() || m.OptionalDeps[d.Name()] == "" {
			t.Errorf("%s: package name %q must equal its directory and appear in optionalDependencies", d.Name(), p.Name)
		}
		if len(p.OS) != 1 || len(p.CPU) != 1 || d.Name() != "nyx-audit-cli-"+packageOS(p.OS[0])+"-"+p.CPU[0] {
			t.Errorf("%s: os/cpu %v/%v must match the directory name", d.Name(), p.OS, p.CPU)
		}
		if !slices.Equal(p.Files, []string{"bin/"}) {
			t.Errorf("%s: files = %v, want [bin/]", d.Name(), p.Files)
		}
	}
	var declared []string
	for k := range m.OptionalDeps {
		declared = append(declared, k)
	}
	slices.Sort(declared)
	slices.Sort(names)
	if !slices.Equal(declared, names) {
		t.Errorf("optionalDependencies %v do not match npm/packages dirs %v", declared, names)
	}
}

// packageOS is the package-name segment for a Node os value; Windows packages
// say "windows" because npm's spam filter refused a win32-x64 name.
func packageOS(nodeOS string) string {
	if nodeOS == "win32" {
		return "windows"
	}
	return nodeOS
}

var extractionPatterns = regexp.MustCompile(`https\.get|ExtractToDirectory|Expand-Archive|"unzip"|"tar"|spawnSync|execSync`)

// #434 — launcher/support scripts must not reintroduce download or extraction.
func TestNpmLauncherHasNoDownloadOrExtraction(t *testing.T) {
	if loc := extractionPatterns.FindString(string(readRepoFile(t, "npm/run.js"))); loc != "" {
		t.Errorf("npm/run.js contains %q; the launcher must only resolve an installed platform package", loc)
	}
}

// #434 — publishing keeps OIDC trusted publishing: id-token permission, no npm tokens.
func TestReleaseWorkflowKeepsTrustedPublishing(t *testing.T) {
	wf := string(readRepoFile(t, ".github/workflows/release.yml"))
	if !strings.Contains(wf, "id-token: write") {
		t.Error("release.yml lost id-token: write, which npm trusted publishing needs")
	}
	for _, banned := range []string{"NPM_TOKEN", "NODE_AUTH_TOKEN", "_authToken", "--provenance=false"} {
		if strings.Contains(wf, banned) {
			t.Errorf("release.yml contains %q; publishing must stay token-free with provenance", banned)
		}
	}
	for _, want := range []string{"npm/copy-binaries.js", "Publish platform packages", "optionalDependencies", "dist.integrity", "refusing to publish a launcher"} {
		if !strings.Contains(wf, want) {
			t.Errorf("release.yml must contain %q", want)
		}
	}
	if strings.Index(wf, "Publish platform packages") > strings.Index(wf, "Publish npm package") {
		t.Error("platform packages must publish before the launcher")
	}
}
