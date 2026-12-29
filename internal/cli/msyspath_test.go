package cli

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/jpvelasco/nyx/internal/testutil"
)

// roundTripOutput points the --output flag at argPath, writes "hello"
// through the writer getWriter returns, and verifies the bytes landed
// at native.
func roundTripOutput(t *testing.T, argPath, native string) {
	t.Helper()
	orig := outputPath
	outputPath = argPath
	defer func() { outputPath = orig }()

	w, err := getWriter()
	if err != nil {
		t.Fatalf("getWriter with --output %q: %v", argPath, err)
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

func TestGetWriterWritesOutputFile(t *testing.T) {
	dir := t.TempDir()
	native := filepath.Join(dir, "out.txt")
	roundTripOutput(t, native, native)
}

func TestGetWriterMSYSOutputPath(t *testing.T) {
	if runtime.GOOS != "windows" {
		// MSYS-style path conversion is Windows-only behaviour; the
		// identity case on other platforms is covered by internal/msyspath.
		return
	}
	dir := t.TempDir()
	native := filepath.Join(dir, "out.txt")
	roundTripOutput(t, testutil.MSYSForm(t, native), native)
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
	f2, err := openFirmwareImage(testutil.MSYSForm(t, native))
	if err != nil {
		t.Fatalf("openFirmwareImage with MSYS-style path: %v", err)
	}
	if err := f2.Close(); err != nil {
		t.Fatal(err)
	}
}
