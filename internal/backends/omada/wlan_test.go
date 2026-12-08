package omada

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

func TestGetWLANGroupsAndSSIDs(t *testing.T) {
	c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "wlan-groups"):
			writeEnvelope(w, 0, "", `{"totalRows":1,"data":[{"id":"g1","name":"Default"}]}`)
		case strings.HasSuffix(r.URL.Path, "/ssids"):
			writeEnvelope(w, 0, "", `{"totalRows":1,"data":[{"id":"s1","name":"iot-wifi","ssid":"iot","enable":true,"vlanId":60,"security":"wpa2"}]}`)
		default:
			writeEnvelope(w, -1600, "bad", "null")
		}
	}))
	groups, err := c.GetWLANGroups(context.Background(), "s1")
	if err != nil || len(groups) != 1 || groups[0].Name != "Default" {
		t.Fatalf("groups = %+v, %v", groups, err)
	}
	ssids, err := c.GetSSIDs(context.Background(), "s1")
	if err != nil || len(ssids) != 1 || ssids[0].SSID != "iot" {
		t.Fatalf("ssids = %+v, %v", ssids, err)
	}
}

func TestCreateUpdateDeleteSSID(t *testing.T) {
	c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost:
			writeEnvelope(w, 0, "", `{"id":"s-new"}`)
		default:
			writeEnvelope(w, 0, "", `{}`)
		}
	}))
	id, err := c.CreateSSID(context.Background(), "s1", SSIDWrite{Name: "iot-wifi", SSID: "iot"})
	if err != nil || id != "s-new" {
		t.Fatalf("create = %q %v", id, err)
	}
	if err := c.UpdateSSID(context.Background(), "s1", "s1", SSIDWrite{Name: "iot-wifi", SSID: "iot"}); err != nil {
		t.Fatalf("update: %v", err)
	}
	if err := c.DeleteSSID(context.Background(), "s1", "s1"); err != nil {
		t.Fatalf("delete: %v", err)
	}
}

func TestWLANErrors(t *testing.T) {
	c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeEnvelope(w, -1, "nope", "null")
	}))
	if _, err := c.GetWLANGroups(context.Background(), "s1"); err == nil {
		t.Fatal("expected groups error")
	}
	if _, err := c.GetSSIDs(context.Background(), "s1"); err == nil {
		t.Fatal("expected ssids error")
	}
	if _, err := c.CreateSSID(context.Background(), "s1", SSIDWrite{Name: "x", SSID: "x"}); err == nil {
		t.Fatal("expected create error")
	}
	if err := c.UpdateSSID(context.Background(), "s1", "s1", SSIDWrite{Name: "x"}); err == nil {
		t.Fatal("expected update error")
	}
	if err := c.DeleteSSID(context.Background(), "s1", "s1"); err == nil {
		t.Fatal("expected delete error")
	}
	empty, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			writeEnvelope(w, 0, "", `{}`)
			return
		}
		writeEnvelope(w, 0, "", `{"totalRows":0}`)
	}))
	if _, err := empty.CreateSSID(context.Background(), "s1", SSIDWrite{Name: "x", SSID: "x"}); err == nil {
		t.Fatal("expected missing id")
	}
	groups, err := empty.GetWLANGroups(context.Background(), "s1")
	if err != nil || groups == nil {
		t.Fatalf("empty groups = %+v %v", groups, err)
	}
}

func TestFindSSIDAndMatch(t *testing.T) {
	rows := []SSID{{ID: "s1", Name: "iot-wifi", SSID: "iot", Enabled: true, VLANID: 60, Security: "wpa2"}}
	got, ok := FindSSID(rows, "iot")
	if !ok || got.ID != "s1" {
		t.Fatalf("FindSSID = %+v %v", got, ok)
	}
	// The service conversion always derives Name (from the request's name
	// or ssid), so a real write payload always carries it.
	w := SSIDWrite{Name: "iot-wifi", SSID: "iot", Enabled: true, VLANID: 60, Security: "wpa2"}
	if !SSIDMatchesWrite(got, w) {
		t.Fatal("want match")
	}
	w.VLANID = 1
	if SSIDMatchesWrite(got, w) {
		t.Fatal("want mismatch")
	}
}

// TestSSIDMatchesWrite_BandAndCaseChangesCount reproduces #181: band-only
// and broadcast-SSID case-only changes must produce an update, not a
// false no-op. Broadcast SSIDs are case-sensitive on the air.
func TestSSIDMatchesWrite_BandAndCaseChangesCount(t *testing.T) {
	s := SSID{Name: "iot-wifi", SSID: "iot", Enabled: true, VLANID: 60, Security: "wpa2", Band: "2.4GHz"}
	base := SSIDWrite{Name: "iot-wifi", SSID: "iot", Enabled: true, VLANID: 60, Security: "wpa2", Band: "2.4GHz"}

	if !SSIDMatchesWrite(s, base) {
		t.Fatal("identical write must match")
	}

	bandChanged := base
	bandChanged.Band = "5GHz"
	if SSIDMatchesWrite(s, bandChanged) {
		t.Error("band-only change must not be a no-op")
	}

	caseChanged := base
	caseChanged.SSID = "IOT"
	if SSIDMatchesWrite(s, caseChanged) {
		t.Error("broadcast-SSID case change must not be a no-op (SSIDs are case-sensitive)")
	}

	nameChanged := base
	nameChanged.Name = "iot-admin-renamed"
	if SSIDMatchesWrite(s, nameChanged) {
		t.Error("administrative-name change must not be a no-op")
	}
}

// wlanScopedHandler serves the WLAN-scoped read hierarchy of a controller
// that rejects the legacy wlan-groups and ssids collections (#425). The
// WLAN list and the first WLAN's SSIDs span two pages; the second WLAN
// repeats one SSID ID so provenance and de-duplication are observable.
func wlanScopedHandler(t *testing.T, failSSIDsFor string) http.HandlerFunc {
	t.Helper()
	page := func(r *http.Request) string { return r.URL.Query().Get("page") }
	return func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/openapi/v1/abc123/sites/s1/wlan-groups", "/openapi/v1/abc123/sites/s1/ssids":
			writeEnvelope(w, -1600, "unsupported", "null")
		case "/openapi/v1/abc123/sites/s1/wireless-network/wlans":
			if page(r) == "2" {
				writeEnvelope(w, 0, "", `{"totalRows":3,"data":[{"id":"w3","name":"Guest"}]}`)
				return
			}
			writeEnvelope(w, 0, "", `{"totalRows":3,"data":[{"id":"w1","name":"Default"},{"id":"w2","name":"IoT"}]}`)
		case "/openapi/v1/abc123/sites/s1/wireless-network/wlans/w1/ssids":
			if page(r) == "2" {
				writeEnvelope(w, 0, "", `{"totalRows":3,"data":[{"id":"s3","name":"c","ssid":"c","enable":true}]}`)
				return
			}
			writeEnvelope(w, 0, "", `{"totalRows":3,"data":[{"id":"s1","name":"a","ssid":"a","enable":true,"vlanId":10},{"id":"s2","name":"b","ssid":"b","enable":false}]}`)
		case "/openapi/v1/abc123/sites/s1/wireless-network/wlans/w2/ssids":
			if failSSIDsFor == "w2" {
				writeEnvelope(w, -1005, "forbidden", "null")
				return
			}
			writeEnvelope(w, 0, "", `{"totalRows":2,"data":[{"id":"s2","name":"b","ssid":"b","enable":false},{"id":"s4","name":"d","ssid":"d","enable":true,"vlanId":60}]}`)
		case "/openapi/v1/abc123/sites/s1/wireless-network/wlans/w3/ssids":
			writeEnvelope(w, 0, "", `{"totalRows":0,"data":[]}`)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			writeEnvelope(w, -1600, "unsupported", "null")
		}
	}
}

func TestWLANScopedReadFallback(t *testing.T) {
	c, _ := newTestClient(t, wlanScopedHandler(t, ""))
	groups, err := c.GetWLANGroups(context.Background(), "s1")
	if err != nil || len(groups) != 3 || groups[0].ID != "w1" || groups[2].Name != "Guest" {
		t.Fatalf("groups = %+v, %v", groups, err)
	}
	ssids, err := c.GetSSIDs(context.Background(), "s1")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, s := range ssids {
		if _, dup := got[s.ID]; dup {
			t.Errorf("duplicate SSID %s in %+v", s.ID, ssids)
		}
		got[s.ID] = s.WLANGroupID
	}
	want := map[string]string{"s1": "w1", "s2": "w1", "s3": "w1", "s4": "w2"}
	if len(got) != len(want) {
		t.Fatalf("ssids = %+v", ssids)
	}
	for id, group := range want {
		if got[id] != group {
			t.Errorf("SSID %s group = %q, want %q (first-seen provenance)", id, got[id], group)
		}
	}
}

// A genuine gap in the scoped hierarchy is an error, never an empty WLAN.
func TestWLANScopedReadGapIsAnError(t *testing.T) {
	c, _ := newTestClient(t, wlanScopedHandler(t, "w2"))
	if ssids, err := c.GetSSIDs(context.Background(), "s1"); err == nil || ssids != nil {
		t.Fatalf("ssids = %+v, %v; want an error for the unreadable WLAN", ssids, err)
	}
	unsupported, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeEnvelope(w, -1600, "unsupported", "null")
	}))
	if _, err := unsupported.GetWLANGroups(context.Background(), "s1"); err == nil {
		t.Fatal("both hierarchies unsupported must be an error")
	}
	if _, err := unsupported.GetSSIDs(context.Background(), "s1"); err == nil {
		t.Fatal("both hierarchies unsupported must be an error")
	}
}

// Read compatibility never widens writes: mutations keep the legacy
// collection even when reads fell back.
func TestWLANScopedReadDoesNotChangeWritePaths(t *testing.T) {
	var written []string
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			written = append(written, r.Method+" "+r.URL.Path)
			writeEnvelope(w, 0, "", `{"id":"s-new"}`)
			return
		}
		wlanScopedHandler(t, "")(w, r)
	})
	if _, err := c.GetSSIDs(context.Background(), "s1"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.CreateSSID(context.Background(), "s1", SSIDWrite{Name: "x", SSID: "x"}); err != nil {
		t.Fatal(err)
	}
	if err := c.UpdateSSID(context.Background(), "s1", "s1", SSIDWrite{Name: "x", SSID: "x"}); err != nil {
		t.Fatal(err)
	}
	for _, w := range written {
		if strings.Contains(w, "wireless-network") {
			t.Errorf("write %q must not use the WLAN-scoped read hierarchy", w)
		}
	}
	if len(written) != 2 {
		t.Fatalf("writes = %v", written)
	}
}
