package testutil

import (
	"runtime"
	"strings"
	"testing"
)

// MSYSForm converts a Windows drive-letter path to its MSYS/Git-Bash
// equivalent (`C:\Users\demo\spec.yaml` becomes "/c/Users/demo/spec.yaml").
// It is only meaningful on Windows and fatals otherwise, or on input that
// is not a drive-letter path; callers guard with their own runtime.GOOS
// checks first. See the internal/msyspath package for the production side.
func MSYSForm(t *testing.T, winPath string) string {
	t.Helper()
	if runtime.GOOS != "windows" || len(winPath) < 3 || winPath[1] != ':' {
		t.Fatalf("MSYSForm requires a Windows drive-letter path, got %q on %s", winPath, runtime.GOOS)
	}
	return "/" + strings.ToLower(winPath[:1]) + strings.ReplaceAll(winPath[2:], `\`, "/")
}
