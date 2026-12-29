package snapshot

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/jpvelasco/nyx/internal/testutil"
)

func TestLoadSnapshotMSYSPath(t *testing.T) {
	dir := t.TempDir()
	native := filepath.Join(dir, "snapshot-msys.json")
	if err := os.WriteFile(native, []byte(`{"status":"ok"}`), 0o600); err != nil { // nosemgrep -- fixture under t.TempDir()
		t.Fatal(err)
	}

	if runtime.GOOS != "windows" {
		// Off Windows an MSYS-style path is an ordinary absolute path and
		// must not be rewritten: reading it fails like any missing file.
		if _, err := LoadSnapshot("/c/definitely-not-here.json"); err == nil {
			t.Fatal("expected an error for an unconverted MSYS-style path off Windows")
		}
		return
	}

	snap, err := LoadSnapshot(testutil.MSYSForm(t, native))
	if err != nil {
		t.Fatalf("LoadSnapshot with MSYS-style path: %v", err)
	}
	if snap == nil {
		t.Fatal("LoadSnapshot returned a nil snapshot without error")
	}
}
