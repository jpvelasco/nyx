package filewrite

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/jpvelasco/nyx/internal/testutil"
)

func TestWriteMSYSPath(t *testing.T) {
	checkMSYSWrite(t, Write)
}

func TestCreateMSYSPath(t *testing.T) {
	checkMSYSWrite(t, Create)
}

func checkMSYSWrite(t *testing.T, write func(string, io.Reader) error) {
	t.Helper()
	const want = "hello"
	if runtime.GOOS != "windows" {
		// The MSYS spelling is a literal absolute path on these platforms.
		err := write("/c/definitely-not-here/out.txt", strings.NewReader(want))
		if !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("write under missing directory = %v, want file not found", err)
		}
		return
	}

	dir := t.TempDir()
	const name = "out.txt"
	if err := write(testutil.MSYSForm(t, filepath.Join(dir, name)), strings.NewReader(want)); err != nil {
		t.Fatal(err)
	}
	got, err := fs.ReadFile(os.DirFS(dir), name)
	if err != nil || string(got) != want {
		t.Fatalf("native file contains %q, error %v, want %q", got, err, want)
	}
}
