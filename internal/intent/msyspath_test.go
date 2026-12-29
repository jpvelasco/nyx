package intent

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// msysForm converts a Windows drive-letter path to its MSYS/Git-Bash
// equivalent ("/c/..."). Call it only on Windows; see internal/msyspath.
func msysForm(t *testing.T, winPath string) string {
	t.Helper()
	if runtime.GOOS != "windows" || len(winPath) < 3 || winPath[1] != ':' {
		t.Fatalf("msysForm requires a Windows drive-letter path, got %q on %s", winPath, runtime.GOOS)
	}
	return "/" + strings.ToLower(winPath[:1]) + strings.ReplaceAll(winPath[2:], `\`, "/")
}

func TestLoadSpecMSYSPath(t *testing.T) {
	dir := t.TempDir()
	native := filepath.Join(dir, "spec.yaml")
	body := []byte("version: 1\nsite: HQ\npolicies: []\n")
	if err := os.WriteFile(native, body, 0o600); err != nil { // nosemgrep -- fixture under t.TempDir()
		t.Fatal(err)
	}

	if runtime.GOOS != "windows" {
		// Off Windows an MSYS-style path is an ordinary absolute path and
		// must not be rewritten: reading it fails like any missing file.
		if _, err := LoadSpec("/c/definitely-not-here.yaml"); err == nil {
			t.Fatal("expected an error for an unconverted MSYS-style path off Windows")
		}
		return
	}

	if _, err := LoadSpec(msysForm(t, native)); err != nil {
		t.Fatalf("LoadSpec with MSYS-style path: %v", err)
	}
}
