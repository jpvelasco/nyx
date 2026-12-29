package cli

import (
	"regexp"
	"runtime"
	"strings"

	"github.com/spf13/cobra"
)

// pathOS is a seam so the Windows rewrite is testable on every platform.
var pathOS = runtime.GOOS

var msysDrivePath = regexp.MustCompile(`^/[a-zA-Z]/`)

// pathFlagNames lists every flag name, on any command, whose value is a
// filesystem path. Add new path flags here.
var pathFlagNames = []string{"ca-cert", "command", "draft-spec", "file", "out", "output", "spec", "write"}

// normalizePath rewrites a Git Bash (MSYS) drive path such as /c/dir to C:/dir
// on Windows, which would otherwise resolve it to \c\dir on the current drive.
// Everything else is returned unchanged.
func normalizePath(path string) string {
	if pathOS != "windows" || !msysDrivePath.MatchString(path) {
		return path
	}
	return strings.ToUpper(path[1:2]) + ":" + path[2:]
}

// normalizePathFlags applies normalizePath to the parsed path flags of cmd.
func normalizePathFlags(cmd *cobra.Command) {
	for _, name := range pathFlagNames {
		if f := cmd.Flags().Lookup(name); f != nil {
			// Setting a string flag cannot fail.
			_ = f.Value.Set(normalizePath(f.Value.String()))
		}
	}
}
