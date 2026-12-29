package intent

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/jpvelasco/nyx/internal/testutil"
)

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

	if _, err := LoadSpec(testutil.MSYSForm(t, native)); err != nil {
		t.Fatalf("LoadSpec with MSYS-style path: %v", err)
	}
}
