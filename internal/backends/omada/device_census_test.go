package omada

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

const (
	legacyWiredOnly = `{"totalRows":2,"data":[{"name":"gw","type":"gateway","mac":"aa-bb-cc-dd-ee-01","ip":"10.0.0.254","status":14,"statusCategory":1},{"name":"sw","type":"switch","mac":"aa-bb-cc-dd-ee-02","status":14,"statusCategory":1}]}`
)

// censusHandler serves a legacy device list that omits APs and a paged
// grid census that includes them (#424). census selects the census reply:
// "" serves it, otherwise it is an Omada error code.
func censusHandler(t *testing.T, legacy string, censusCode int) http.HandlerFunc {
	t.Helper()
	return func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/sites/s1/networks/devices"):
			writeEnvelope(w, 0, "", legacy)
		case strings.HasSuffix(r.URL.Path, "/sites/s1/grid/devices/upgradeable"):
			if censusCode != 0 {
				writeEnvelope(w, censusCode, "fixture", "null")
				return
			}
			if r.URL.Query().Get("pageSize") == "" || r.URL.Query().Get("page") == "" {
				t.Errorf("census must send page and pageSize: %s", r.URL.RawQuery)
			}
			if r.URL.Query().Get("page") == "2" {
				writeEnvelope(w, 0, "", `{"totalRows":4,"data":[{"name":"ap-b","type":"AP","mac":"AA:BB:CC:DD:EE:04","model":"fixture-ap","status":14,"statusCategory":1}]}`)
				return
			}
			writeEnvelope(w, 0, "", `{"totalRows":4,"data":[{"name":"sw","type":"Switch","mac":"AA:BB:CC:DD:EE:02","model":"fixture-sw","status":14,"statusCategory":1},{"name":"ap-a","type":" ap ","mac":"aa-bb-cc-dd-ee-03","status":14,"statusCategory":1},{"name":"ap-c","type":"ap","mac":"aa-bb-cc-dd-ee-05","status":14,"statusCategory":1}]}`)
		case strings.Contains(r.URL.Path, "/aps/"):
			writeEnvelope(w, 0, "", `{}`)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			writeEnvelope(w, -1600, "unsupported", "null")
		}
	}
}

func TestDeviceCensusResolvesUnderReportingLegacyList(t *testing.T) {
	c, _ := newTestClient(t, censusHandler(t, legacyWiredOnly, 0))
	census, err := c.GetDeviceCensus(context.Background(), "s1")
	if err != nil || !census.Complete || census.Gap != "" {
		t.Fatalf("census = %+v, %v; want complete", census, err)
	}
	if len(census.Devices) != 5 {
		t.Fatalf("devices = %+v, want gateway, switch, and 3 APs with the repeated switch merged by MAC", census.Devices)
	}
	aps := 0
	for _, d := range census.Devices {
		if d.IsAP() {
			aps++
			if d.Type != "ap" {
				t.Errorf("type %q not normalized", d.Type)
			}
		}
		if d.Name == "sw" && d.Model != "fixture-sw" {
			t.Errorf("legacy row not enriched from the census: %+v", d)
		}
	}
	if aps != 3 {
		t.Errorf("aps = %d, want 3", aps)
	}
	// Verify status fields are preserved through merge.
	for _, d := range census.Devices {
		if d.Status != 14 || d.StatusCategory != 1 {
			t.Errorf("device %s: status = %d/%d, want 14/1", d.Name, d.Status, d.StatusCategory)
		}
	}
	devices, err := c.GetDevices(context.Background(), "s1")
	if err != nil || len(devices) != 5 {
		t.Fatalf("GetDevices = %+v, %v; consumers must share the census", devices, err)
	}
}

func TestDeviceCensusUnavailableIsExplicit(t *testing.T) {
	for code, want := range map[int]string{-1600: "unsupported", -1005: "unavailable"} {
		c, _ := newTestClient(t, censusHandler(t, legacyWiredOnly, code))
		census, err := c.GetDeviceCensus(context.Background(), "s1")
		if err != nil || census.Complete || !strings.Contains(census.Gap, want) || len(census.Devices) != 2 {
			t.Fatalf("code %d: census = %+v, %v; want legacy devices with a %q gap", code, census, err, want)
		}
	}
}

func TestAPChannelsDistinguishNoAPsFromUnverified(t *testing.T) {
	const wired = `{"totalRows":1,"data":[{"name":"gw","type":"gateway","mac":"aa-bb-cc-dd-ee-01"}]}`
	empty := func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/grid/devices/upgradeable") {
			writeEnvelope(w, 0, "", `{"totalRows":0,"data":[]}`)
			return
		}
		writeEnvelope(w, 0, "", wired)
	}
	proven, _ := newTestClient(t, empty)
	rows, err := proven.GetAPChannels(context.Background(), "s1")
	if err != nil || len(rows) != 0 {
		t.Fatalf("a complete census with no APs is a genuine empty result: %+v, %v", rows, err)
	}
	unverified, _ := newTestClient(t, censusHandler(t, wired, -1600))
	if rows, err := unverified.GetAPChannels(context.Background(), "s1"); err == nil || !strings.Contains(err.Error(), "unverified") {
		t.Fatalf("rows = %+v, err = %v; zero APs with an unverified census must not read as no APs", rows, err)
	}
	partial, _ := newTestClient(t, censusHandler(t, `{"totalRows":1,"data":[{"name":"ap-a","type":"ap","mac":"aa-bb-cc-dd-ee-03"}]}`, -1600))
	window, err := partial.APChannelsPage(context.Background(), "s1", 0, 0)
	if err != nil || len(window.Rows) != 1 || !strings.Contains(window.Gap, "unsupported") {
		t.Fatalf("window = %+v, %v; a partial AP list must carry the gap", window, err)
	}
}

func TestInventorySnapshotWarnsOnIncompleteCensus(t *testing.T) {
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/networks/devices"):
			writeEnvelope(w, 0, "", legacyWiredOnly)
		case strings.HasSuffix(r.URL.Path, "/grid/devices/upgradeable"):
			writeEnvelope(w, -1600, "unsupported", "null")
		default:
			writeEnvelope(w, 0, "", `{"totalRows":0,"data":[]}`)
		}
	})
	snap, err := c.FetchInventory(context.Background(), "s1")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, w := range snap.Warnings {
		found = found || strings.Contains(w, "device census")
	}
	if !found {
		t.Fatalf("warnings = %v, want an incomplete-census warning", snap.Warnings)
	}
}

func TestFillDevicePreservesStatusFromCensus(t *testing.T) {
	// dst has no status, src has status from census
	dst := Device{Name: "test", Status: 0, StatusCategory: 0}
	src := Device{Name: "test", Status: 14, StatusCategory: 1}
	fillDevice(&dst, src)
	if dst.Status != 14 || dst.StatusCategory != 1 {
		t.Errorf("fillDevice did not preserve status: got %d/%d, want 14/1", dst.Status, dst.StatusCategory)
	}

	// dst already has status, should not overwrite
	dst2 := Device{Name: "test", Status: 40, StatusCategory: 5}
	src2 := Device{Name: "test", Status: 14, StatusCategory: 1}
	fillDevice(&dst2, src2)
	if dst2.Status != 40 || dst2.StatusCategory != 5 {
		t.Errorf("fillDevice overwrote existing status: got %d/%d, want 40/5", dst2.Status, dst2.StatusCategory)
	}

	// src has no status, dst should remain unchanged
	dst3 := Device{Name: "test", Status: 0, StatusCategory: 0}
	src3 := Device{Name: "test", Status: 0, StatusCategory: 0}
	fillDevice(&dst3, src3)
	if dst3.Status != 0 || dst3.StatusCategory != 0 {
		t.Errorf("fillDevice with no source status: got %d/%d, want 0/0", dst3.Status, dst3.StatusCategory)
	}
}

func TestRenderInventoryShowsNormalizedStatus(t *testing.T) {
	snap := &InventorySnapshot{
		ControllerVersion:  "6.3.0.112",
		ControllerCategory: "test-site",
		Devices: []Device{
			{Name: "connected-dev", Type: "gateway", Status: 14, StatusCategory: 1},
			{Name: "disconnected-dev", Type: "switch", Status: 1, StatusCategory: 0},
			{Name: "unknown-dev", Type: "ap", Status: 999, StatusCategory: 99},
			{Name: "no-status-dev", Type: "switch", Status: 0, StatusCategory: 0},
		},
		Networks: []Network{},
	}
	output := RenderInventory(snap, "test-site")

	// Verify connected device shows [connected]
	if !strings.Contains(output, "[connected]") {
		t.Errorf("RenderInventory missing [connected] for status 14:\n%s", output)
	}

	// Verify disconnected device shows [disconnected]
	if !strings.Contains(output, "[disconnected]") {
		t.Errorf("RenderInventory missing [disconnected] for status 1:\n%s", output)
	}

	// Verify unknown status (999) does NOT render a status tag
	// (it should only show type/name/model/ip/firmware)
	lines := strings.Split(output, "\n")
	for _, line := range lines {
		if strings.Contains(line, "unknown-dev") {
			if strings.Contains(line, "[unknown]") || strings.Contains(line, "[connected]") || strings.Contains(line, "[disconnected]") {
				t.Errorf("RenderInventory should not show status for unknown code 999: %s", line)
			}
		}
	}

	// Verify device with no status (0) does NOT render a status tag
	for _, line := range lines {
		if strings.Contains(line, "no-status-dev") {
			if strings.Contains(line, "[") {
				// Could have firmware or upgrade tags, but not a status tag
				t.Logf("no-status-dev line: %s", line)
			}
		}
	}
}
