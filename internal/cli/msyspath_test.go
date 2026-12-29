package cli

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

func TestGetWriterWritesOutputFile(t *testing.T) {
	dir := t.TempDir()
	native := filepath.Join(dir, "out.txt")
	orig := outputPath
	outputPath = native
	defer func() { outputPath = orig }()

	w, err := getWriter()
	if err != nil {
		t.Fatalf("getWriter: %v", err)
	}
	if _, err := w.WriteString("hello"); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(native) // nosemgrep: go_filesystem_rule-fileread -- path built under t.TempDir()
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "hello" {
		t.Fatalf("wrote %q, want %q", got, "hello")
	}
}

func TestGetWriterMSYSOutputPath(t *testing.T) {
	if runtime.GOOS != "windows" {
		// MSYS-style path conversion is Windows-only behaviour; the
		// identity case on other platforms is covered by internal/msyspath.
		return
	}
	dir := t.TempDir()
	native := filepath.Join(dir, "out.txt")
	orig := outputPath
	outputPath = msysForm(t, native)
	defer func() { outputPath = orig }()

	w, err := getWriter()
	if err != nil {
		t.Fatalf("getWriter with MSYS-style --output: %v", err)
	}
	if _, err := w.WriteString("hello"); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(native) // nosemgrep: go_filesystem_rule-fileread -- path built under t.TempDir()
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "hello" {
		t.Fatalf("wrote %q, want %q", got, "hello")
	}
}

func TestOpenFirmwareImageMSYSPath(t *testing.T) {
	dir := t.TempDir()
	native := filepath.Join(dir, "fw.bin")
	if err := os.WriteFile(native, []byte("firmware"), 0o600); err != nil { // nosemgrep -- fixture under t.TempDir()
		t.Fatal(err)
	}

	f, err := openFirmwareImage(native)
	if err != nil {
		t.Fatalf("openFirmwareImage: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	if runtime.GOOS != "windows" {
		return
	}
	f2, err := openFirmwareImage(msysForm(t, native))
	if err != nil {
		t.Fatalf("openFirmwareImage with MSYS-style path: %v", err)
	}
	if err := f2.Close(); err != nil {
		t.Fatal(err)
	}
}
