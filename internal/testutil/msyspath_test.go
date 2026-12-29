package testutil

import (
	"runtime"
	"testing"
)

func TestMSYSForm(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("MSYSForm is Windows-only")
	}
	for _, tc := range []struct{ in, want string }{
		{`C:\Users\demo\spec.yaml`, "/c/Users/demo/spec.yaml"},
		{`D:\nyx\snapshots\snap.json`, "/d/nyx/snapshots/snap.json"},
		{`E:\fw.bin`, "/e/fw.bin"},
	} {
		if got := MSYSForm(t, tc.in); got != tc.want {
			t.Errorf("MSYSForm(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
