package filewrite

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

	if err := Write(msysForm(t, native), strings.NewReader("hello")); err != nil {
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
