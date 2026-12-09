package omada

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// #436 — EndSession is the one best-effort cleanup path; it must clear the
// session exactly like Logout and never surface an error to callers.
func TestEndSessionClearsCredentials(t *testing.T) {
	c, _ := newTestClient(t, nil)
	c.token, c.clientID, c.clientSecret = "tok", "id", "secret"
	c.EndSession(context.Background())
	if c.token != "" || c.clientID != "" || c.clientSecret != "" {
		t.Fatalf("session not cleared: token=%q id=%q secret=%q", c.token, c.clientID, c.clientSecret)
	}
	c.EndSession(context.Background()) // idempotent once cleared
}

// TestNoBareLogoutOutsideHelper fails when production code calls Client.Logout
// directly. Cleanup goes through EndSession so the ignored error is documented
// in exactly one place instead of being suppressed at every call site.
func TestNoBareLogoutOutsideHelper(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	call := regexp.MustCompile(`\.Logout\(`)
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "vendor":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		if filepath.Base(path) == "client.go" && strings.HasSuffix(filepath.Dir(path), filepath.Join("backends", "omada")) {
			return nil // the definition and the helper itself
		}
		src, err := os.ReadFile(path) // #nosec G304 G122 — walking this repository's own sources
		if err != nil {
			return err
		}
		for i, line := range strings.Split(string(src), "\n") {
			if call.MatchString(line) && !strings.HasPrefix(strings.TrimSpace(line), "//") {
				t.Errorf("%s:%d calls Logout directly; use client.EndSession(ctx)", path, i+1)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
