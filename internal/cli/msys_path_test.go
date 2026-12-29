package cli

import (
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func setPathOS(t *testing.T, goos string) {
	t.Helper()
	old := pathOS
	pathOS = goos
	t.Cleanup(func() { pathOS = old })
}

func TestNormalizePath(t *testing.T) {
	tests := []struct{ goos, in, want string }{
		{"windows", "/c/dir/spec.yaml", "C:/dir/spec.yaml"},
		{"windows", "/D/", "D:/"},
		{"windows", "C:/dir/spec.yaml", "C:/dir/spec.yaml"},
		{"windows", `\c\dir`, `\c\dir`},
		{"windows", "/tmp/spec.yaml", "/tmp/spec.yaml"},
		{"windows", "dir/c/spec.yaml", "dir/c/spec.yaml"},
		{"windows", "//server/share", "//server/share"},
		{"windows", "-", "-"},
		{"windows", "", ""},
		{"linux", "/c/dir/spec.yaml", "/c/dir/spec.yaml"},
	}
	for _, tc := range tests {
		setPathOS(t, tc.goos)
		if got := normalizePath(tc.in); got != tc.want {
			t.Errorf("normalizePath(%q) on %s = %q, want %q", tc.in, tc.goos, got, tc.want)
		}
	}
}

func TestRootPreRunNormalizesPathFlags(t *testing.T) {
	setPathOS(t, "windows")
	cmd := &cobra.Command{Use: "x"}
	var spec, other string
	cmd.Flags().StringVar(&spec, "spec", "", "")
	cmd.Flags().StringVar(&other, "target", "", "")
	if err := cmd.ParseFlags([]string{"--spec", "/c/dir/spec.yaml", "--target", "/c/dir"}); err != nil {
		t.Fatal(err)
	}

	rootCmd.PersistentPreRun(cmd, nil)

	if spec != "C:/dir/spec.yaml" || other != "/c/dir" {
		t.Fatalf("spec = %q, target = %q", spec, other)
	}
}

func TestSnapshotBaselineNormalizesArgument(t *testing.T) {
	setPathOS(t, "windows")
	err := snapshotBaselineCmd.RunE(snapshotBaselineCmd, []string{"/c/missing/snapshot.json"})
	if err == nil || !strings.Contains(err.Error(), "loading snapshot C:/missing/snapshot.json") {
		t.Fatalf("error = %v, want the Windows-form path", err)
	}
}
