package filewrite

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/jpvelasco/nyx/internal/testutil"
)

func TestWriteMSYSPath(t *testing.T) {
	dir := t.TempDir()
	native := filepath.Join(dir, "out.txt")

	if runtime.GOOS != "windows" {
		// Off Windows an MSYS-style path is an ordinary absolute path and
		// must not be rewritten: writing it fails like any missing directory.
		if err := Write("/c/definitely-not-here/out.txt", strings.NewReader("x")); err == nil {
			t.Fatal("expected an error for an unconverted MSYS-style path off Windows")
		}
		return
	}

	if err := Write(testutil.MSYSForm(t, native), strings.NewReader("hello")); err != nil {
		t.Fatalf("Write with MSYS-style path: %v", err)
	}
	got, err := os.ReadFile(native) // nosemgrep: go_filesystem_rule-fileread -- path built under t.TempDir()
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "hello" {
		t.Fatalf("wrote %q, want %q", got, "hello")
	}
}

// TestCreateMSYSPath covers the exclusive-create counterpart of TestWriteMSYSPath:
// a Git Bash-style --draft-spec argument must create the file at the native
// location, and stay unconverted elsewhere.
func TestCreateMSYSPath(t *testing.T) {
	dir := t.TempDir()
	native := filepath.Join(dir, "created.txt")

	if runtime.GOOS != "windows" {
		if err := Create("/c/definitely-not-here/created.txt", strings.NewReader("x")); err == nil {
			t.Fatal("expected an error for an unconverted MSYS-style path off Windows")
		}
		return
	}

	if err := Create(testutil.MSYSForm(t, native), strings.NewReader("hello")); err != nil {
		t.Fatalf("Create with MSYS-style path: %v", err)
	}
	got, err := os.ReadFile(native) // nosemgrep: go_filesystem_rule-fileread -- path built under t.TempDir()
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "hello" {
		t.Fatalf("wrote %q, want %q", got, "hello")
	}
}
