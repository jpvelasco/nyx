package msyspath

import (
	"runtime"
	"testing"
)

func TestNormalize(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"lowercase drive", "/c/Users/demo/spec.yaml", "C:/Users/demo/spec.yaml"},
		{"uppercase drive", "/C/Users/demo/spec.yaml", "C:/Users/demo/spec.yaml"},
		{"path with spaces", "/d/Program Files/nyx/nyx.exe", "D:/Program Files/nyx/nyx.exe"},
		{"file directly under drive root", "/e/snap.json", "E:/snap.json"},
		{"multi-letter prefix unchanged", "/cy/gnu/foo", "/cy/gnu/foo"},
		{"drive without trailing slash unchanged", "/c", "/c"},
		{"plain absolute unchanged", "/etc/nyx/spec.yaml", "/etc/nyx/spec.yaml"},
		{"relative unchanged", "specs/homelab.yaml", "specs/homelab.yaml"},
		{"dot-relative unchanged", "./specs/homelab.yaml", "./specs/homelab.yaml"},
		{"windows form unchanged", "C:/Users/demo/spec.yaml", "C:/Users/demo/spec.yaml"},
		{"windows backslash unchanged", `C:\Users\demo\spec.yaml`, `C:\Users\demo\spec.yaml`},
		{"UNC unchanged", "//server/share/spec.yaml", "//server/share/spec.yaml"},
		{"empty unchanged", "", ""},
		{"single slash unchanged", "/", "/"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Normalize(tt.in); got != tt.want {
				t.Errorf("Normalize(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestMaybe(t *testing.T) {
	const in = "/c/Users/demo/spec.yaml"
	got := Maybe(in)
	if runtime.GOOS == "windows" {
		const want = "C:/Users/demo/spec.yaml"
		if got != want {
			t.Errorf("Maybe(%q) = %q, want %q on windows", in, got, want)
		}
		return
	}
	if got != in {
		t.Errorf("Maybe(%q) = %q, want unchanged on %s", in, got, runtime.GOOS)
	}
}
