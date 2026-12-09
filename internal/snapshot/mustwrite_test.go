package snapshot

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

// mustWrite writes a test fixture and fails the test if the write fails, so
// fixtures are never silently missing.
func mustWrite(t testing.TB, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("writing fixture %s: %v", filepath.Base(path), err)
	}
}

// failRecorder captures Fatalf from mustWrite without stopping the real test.
type failRecorder struct {
	testing.TB
	failed bool
	msg    string
}

func (f *failRecorder) Helper() {}
func (f *failRecorder) Fatalf(format string, args ...any) {
	f.failed = true
	f.msg = format
}

// #437 — the helper writes the exact bytes with owner-only permissions and
// reports a failed write instead of ignoring it.
func TestMustWrite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "fixture.json")
	mustWrite(t, path, []byte(`{"a":1}`))
	got, err := fs.ReadFile(os.DirFS(dir), "fixture.json")
	if err != nil || string(got) != `{"a":1}` {
		t.Fatalf("read back %q, %v", got, err)
	}
	if runtime.GOOS != "windows" { // POSIX permissions are not enforced on Windows
		if info, err := os.Stat(path); err != nil || info.Mode().Perm()&0o077 != 0 {
			t.Fatalf("fixture must be owner-only, got %v (%v)", info.Mode(), err)
		}
	}
	rec := &failRecorder{TB: t}
	mustWrite(rec, filepath.Join(dir, "missing-dir", "fixture.json"), []byte("x"))
	if !rec.failed || !strings.Contains(rec.msg, "writing fixture") {
		t.Fatalf("failed write was not reported: %+v", rec)
	}
}

// TestSnapshotTestsCheckWriteErrors keeps this package's tests from going back
// to discarding os.WriteFile errors behind nolint: fixtures go through
// mustWrite, or the call is wrapped in an explicit error check.
func TestSnapshotTestsCheckWriteErrors(t *testing.T) {
	bare := regexp.MustCompile(`^\s*os\.WriteFile\(`)
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, "_test.go") || filepath.Base(path) == "mustwrite_test.go" {
			return err
		}
		src, err := os.ReadFile(path) // #nosec G304 — this package's own test sources
		if err != nil {
			return err
		}
		for i, line := range strings.Split(string(src), "\n") {
			if bare.MatchString(line) || strings.Contains(line, "nolint:errcheck") {
				t.Errorf("%s:%d discards a write error; use mustWrite(t, path, data)", path, i+1)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
