package omada

import (
	"context"
	"net/http"
	"testing"
)

func TestGetDHCPServerInfo(t *testing.T) {
	c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/openapi/v1/abc123/sites/s1/networks/n1/dhcp-server-info" {
			t.Errorf("path = %s", r.URL.Path)
		}
		writeEnvelope(w, 0, "", `{"availableIpCount":12,"totalIpCount":180,"ipaddrStart":"10.0.10.20","ipaddrEnd":"10.0.10.200"}`)
	}))
	info, err := c.GetDHCPServerInfo(context.Background(), "s1", "n1")
	if err != nil {
		t.Fatalf("GetDHCPServerInfo: %v", err)
	}
	if info.AvailableIPs != 12 || info.TotalIPs != 180 || info.Start != "10.0.10.20" {
		t.Fatalf("info = %+v", info)
	}
}

func TestGetDHCPSnoopStatusAndRules(t *testing.T) {
	c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/openapi/v1/abc123/sites/s1/dhcpSnoops/status":
			writeEnvelope(w, 0, "", `{"enable":true}`)
		case "/openapi/v1/abc123/sites/s1/dhcpSnoops":
			writeEnvelope(w, 0, "", `{"totalRows":1,"data":[{"id":"r1","name":"trust-ports","enabled":true}]}`)
		default:
			t.Errorf("path = %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	st, err := c.GetDHCPSnoopStatus(context.Background(), "s1")
	if err != nil || st == nil || !st.Enabled {
		t.Fatalf("status = %+v err=%v", st, err)
	}
	cStatus, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeEnvelope(w, 0, "", `{"status":true}`)
	}))
	st, err = cStatus.GetDHCPSnoopStatus(context.Background(), "s1")
	if err != nil || st == nil || !st.Enabled {
		t.Fatalf("status-flag = %+v err=%v", st, err)
	}
	rules, err := c.GetDHCPSnoops(context.Background(), "s1")
	if err != nil || len(rules) != 1 || rules[0].Name != "trust-ports" || !rules[0].Enabled {
		t.Fatalf("rules = %+v err=%v", rules, err)
	}
}

func TestDHCPReads_Errors(t *testing.T) {
	c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeEnvelope(w, -1, "boom", "null")
	}))
	if _, err := c.GetDHCPServerInfo(context.Background(), "s1", "n1"); err == nil {
		t.Fatal("expected server-info error")
	}
	if _, err := c.GetDHCPSnoopStatus(context.Background(), "s1"); err == nil {
		t.Fatal("expected snoop-status error")
	}
	if _, err := c.GetDHCPSnoops(context.Background(), "s1"); err == nil {
		t.Fatal("expected snoop-rules error")
	}
	if _, err := c.GetLANMulticasts(context.Background(), "s1"); err == nil {
		t.Fatal("expected multicast error")
	}
}

func TestGetLANMulticasts(t *testing.T) {
	c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/openapi/v1/abc123/sites/s1/lan-multicasts" {
			t.Errorf("path = %s", r.URL.Path)
		}
		writeEnvelope(w, 0, "", `{"totalRows":1,"data":[{"id":"m1","name":"drop-ssdp","status":true}]}`)
	}))
	rows, err := c.GetLANMulticasts(context.Background(), "s1")
	if err != nil || len(rows) != 1 || rows[0].Name != "drop-ssdp" || !rows[0].Enabled {
		t.Fatalf("rows = %+v err=%v", rows, err)
	}
}

func TestSnoopingVisibility(t *testing.T) {
	for _, tc := range []struct {
		body  string
		known bool
	}{{`{}`, false}, {`{"status":false}`, true}, {`{"enable":false}`, true}} {
		c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { writeEnvelope(w, 0, "", tc.body) }))
		got, err := c.GetDHCPSnoopStatus(t.Context(), "site")
		if (err == nil) != tc.known || (got != nil && got.Enabled) {
			t.Fatalf("unexpected DHCP snooping result %+v, %v", got, err)
		}
	}
}

// The controller reports the site-wide switch as dhcpSnoopEnable; enable and
// status are compatibility aliases for responses that carry them instead
// (issue #420).
func TestGetDHCPSnoopStatus_DHCPEnableAlias(t *testing.T) {
	for _, tc := range []struct {
		body string
		want bool
	}{
		{`{"dhcpSnoopEnable":true}`, true},
		{`{"dhcpSnoopEnable":false}`, false},
	} {
		c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			writeEnvelope(w, 0, "", tc.body)
		}))
		got, err := c.GetDHCPSnoopStatus(t.Context(), "site")
		if err != nil || got == nil || got.Enabled != tc.want {
			t.Fatalf("body %s: status = %+v, err = %v", tc.body, got, err)
		}
	}
}

// Conflicting aliases resolve to the first reported one, in the fixed order
// dhcpSnoopEnable, enable, status — a disabled explicit setting must not be
// OR-ed back to enabled by a stale alias. No alias at all stays unavailable.
func TestGetDHCPSnoopStatus_AliasPrecedence(t *testing.T) {
	for _, tc := range []struct {
		body  string
		want  bool
		known bool
	}{
		{`{"dhcpSnoopEnable":false,"enable":true,"status":true}`, false, true},
		{`{"dhcpSnoopEnable":true,"enable":false}`, true, true},
		{`{"enable":false,"status":true}`, false, true},
		{`{"enable":true,"status":false}`, true, true},
		{`{"status":true}`, true, true},
		{`{}`, false, false},
	} {
		c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			writeEnvelope(w, 0, "", tc.body)
		}))
		got, err := c.GetDHCPSnoopStatus(t.Context(), "site")
		if (err == nil) != tc.known {
			t.Fatalf("body %s: err = %v, want known=%v", tc.body, err, tc.known)
		}
		if tc.known && (got == nil || got.Enabled != tc.want) {
			t.Fatalf("body %s: status = %+v, want enabled=%v", tc.body, got, tc.want)
		}
	}
}
