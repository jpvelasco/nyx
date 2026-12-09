package cli

import (
	"testing"

	"github.com/jpvelasco/nyx/internal/service"
)

// #428 — the table must not turn missing runtime data into "down" or zero.
func TestPortRuntimeCells(t *testing.T) {
	up, down, mbps := true, false, 1000
	for _, tc := range []struct {
		name        string
		rt          *service.OmadaPortRuntime
		link, speed string
	}{
		{"no runtime block", nil, "-", "-"},
		{"unavailable", &service.OmadaPortRuntime{Status: "unavailable"}, "-", "-"},
		{"ambiguous", &service.OmadaPortRuntime{Status: "ambiguous", LinkUp: &up}, "-", "-"},
		{"reported but empty", &service.OmadaPortRuntime{Status: "reported"}, "-", "-"},
		{"up at 1000M", &service.OmadaPortRuntime{Status: "reported", LinkUp: &up, NegotiatedMbps: &mbps}, "up", "1000M"},
		{"down", &service.OmadaPortRuntime{Status: "reported", LinkUp: &down}, "down", "-"},
	} {
		if link, speed := portRuntimeCells(tc.rt); link != tc.link || speed != tc.speed {
			t.Errorf("%s: got %q/%q, want %q/%q", tc.name, link, speed, tc.link, tc.speed)
		}
	}
}
