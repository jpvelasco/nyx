// Package msyspath normalizes MSYS/Git-Bash-style path arguments on Windows.
//
// Git Bash and other MSYS2 shells pass POSIX-style paths such as
// /c/Users/... to native Windows executables. Windows does not understand
// that form: a leading slash resolves against the root of the current
// drive, so the runtime looks for <currentdrive>:\c\Users\... and fails
// with a confusing "path not found" error. Normalize rewrites the MSYS
// form to its Windows equivalent (/c/Users/... -> C:/Users/...).
package msyspath

import (
	"regexp"
	"runtime"
	"strings"
)

// msysDriveRoot matches an MSYS-style single-letter drive root: "/c/" or "/C/".
var msysDriveRoot = regexp.MustCompile(`^/([a-zA-Z])/`)

// Normalize converts an MSYS-style path argument to Windows form.
//
// "/c/Users/demo/spec.yaml" becomes "C:/Users/demo/spec.yaml". Forward
// slashes are kept: Windows and the Go runtime accept them everywhere.
// Arguments that are not MSYS-style are returned unchanged, including
// UNC-style "//server/share" paths, plain absolute paths, relative
// paths, and existing Windows-form paths.
func Normalize(arg string) string {
	m := msysDriveRoot.FindStringSubmatch(arg)
	if m == nil {
		return arg
	}
	return strings.ToUpper(m[1]) + ":" + arg[2:]
}

// Maybe normalizes an MSYS-style path argument only when running on
// Windows. On other platforms the argument is returned unchanged: "/c/..."
// is an ordinary absolute path there and must not be rewritten.
func Maybe(arg string) string {
	if runtime.GOOS != "windows" {
		return arg
	}
	return Normalize(arg)
}
