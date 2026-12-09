package omada

import (
	"context"
	"net/http"
	"strings"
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
	if !isInt(info.AvailableIPs, 12) || !isInt(info.TotalIPs, 180) || info.Start != "10.0.10.20" {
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

// #420 — the observed field is dhcpSnoopEnable; explicit false, missing and
// unsupported stay distinct, and aliases resolve by a fixed precedence.
func TestGetDHCPSnoopStatusFieldNames(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       bool
		wantErr    string
	}{
		{name: "dhcpSnoopEnable true", body: `{"dhcpSnoopEnable":true}`, want: true},
		{name: "dhcpSnoopEnable false is a known disabled state", body: `{"dhcpSnoopEnable":false}`},
		{name: "enable alias", body: `{"enable":true}`, want: true},
		{name: "status alias", body: `{"status":true}`, want: true},
		{name: "dhcpSnoopEnable wins over aliases", body: `{"dhcpSnoopEnable":false,"enable":true,"status":true}`},
		{name: "enable wins over status", body: `{"enable":false,"status":true}`},
		{name: "null dhcpSnoopEnable falls through to alias", body: `{"dhcpSnoopEnable":null,"enable":true}`, want: true},
		{name: "empty result is unreported", body: `{}`, wantErr: "was not reported"},
		{name: "only null fields are unreported", body: `{"dhcpSnoopEnable":null}`, wantErr: "was not reported"},
		{name: "unrelated fields are unreported", body: `{"other":true}`, wantErr: "was not reported"},
		{name: "mistyped field is an error not a disabled state", body: `{"dhcpSnoopEnable":"false"}`, wantErr: "DHCP snooping status"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { writeEnvelope(w, 0, "", tc.body) }))
			got, err := c.GetDHCPSnoopStatus(t.Context(), "site")
			if tc.wantErr != "" {
				if err == nil || got != nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("got %+v, %v; want error containing %q", got, err, tc.wantErr)
				}
				return
			}
			if err != nil || got == nil || got.Enabled != tc.want {
				t.Fatalf("got %+v, %v; want Enabled=%t", got, err, tc.want)
			}
		})
	}
}

func isInt(p *int, want int) bool { return p != nil && *p == want }

// #419 — flat and range-based envelopes; measured zero is not absent data.
func TestGetDHCPServerInfoEnvelopes(t *testing.T) {
	for _, tc := range []struct {
		name, body   string
		avail, total *int // nil = must be unknown
		ranges       int
		start, end   string
		wantErr      string
	}{
		{name: "flat", body: `{"availableIpCount":12,"totalIpCount":180,"ipaddrStart":"10.0.0.2","ipaddrEnd":"10.0.0.9"}`, avail: ip(12), total: ip(180), start: "10.0.0.2", end: "10.0.0.9"},
		{name: "flat measured zero is a known exhausted pool", body: `{"availableIpCount":0,"totalIpCount":50}`, avail: ip(0), total: ip(50)},
		{name: "ranges are summed", body: `{"ranges":[{"ipaddrStart":"10.0.0.2","ipaddrEnd":"10.0.0.9","availableIpCount":3,"totalIpCount":8},{"ipaddrStart":"10.0.0.20","ipaddrEnd":"10.0.0.29","availableIpCount":0,"totalIpCount":10}]}`, avail: ip(3), total: ip(18), ranges: 2},
		{name: "single range supplies start and end", body: `{"ranges":[{"ipaddrStart":"10.0.0.2","ipaddrEnd":"10.0.0.9","availableIpCount":0,"totalIpCount":8}]}`, avail: ip(0), total: ip(8), ranges: 1, start: "10.0.0.2", end: "10.0.0.9"},
		{name: "flat counters win over ranges", body: `{"availableIpCount":5,"ranges":[{"availableIpCount":1}]}`, avail: ip(5), ranges: 1},
		{name: "range without counters is unknown, never zero", body: `{"ranges":[{}]}`, ranges: 1},
		{name: "one incomplete range leaves the aggregate unknown", body: `{"ranges":[{"availableIpCount":3,"totalIpCount":8},{"totalIpCount":10}]}`, total: ip(18), ranges: 2},
		{name: "empty ranges array is unknown", body: `{"ranges":[]}`},
		{name: "empty response is unknown", body: `{}`},
		{name: "unsupported shape is unknown", body: `{"pool":{"free":4}}`},
		{name: "negative counter is malformed", body: `{"availableIpCount":-1}`, wantErr: "malformed"},
		{name: "negative range counter is malformed", body: `{"ranges":[{"totalIpCount":-4}]}`, wantErr: "malformed"},
		{name: "ranges of the wrong type is malformed", body: `{"ranges":"none"}`, wantErr: "getting DHCP server info"},
		{name: "non-numeric counter is malformed", body: `{"availableIpCount":"many"}`, wantErr: "getting DHCP server info"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { writeEnvelope(w, 0, "", tc.body) }))
			info, err := c.GetDHCPServerInfo(t.Context(), "s1", "n1")
			if tc.wantErr != "" {
				if err == nil || info != nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("got %+v, %v; want error containing %q", info, err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !sameInt(info.AvailableIPs, tc.avail) || !sameInt(info.TotalIPs, tc.total) || len(info.Ranges) != tc.ranges || info.Start != tc.start || info.End != tc.end {
				t.Fatalf("info = %+v ranges=%+v", info, info.Ranges)
			}
		})
	}
}

func ip(v int) *int { return &v }

func sameInt(a, b *int) bool { return (a == nil) == (b == nil) && (a == nil || *a == *b) }
