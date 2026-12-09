package service

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	omadabackend "github.com/jpvelasco/nyx/internal/backends/omada"
)

func countersRow(t *testing.T, body string) omadabackend.PortCounters {
	t.Helper()
	var r omadabackend.PortCounters
	if err := json.Unmarshal([]byte(body), &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func runtimeOf(t *testing.T, rows []omadabackend.PortCounters, err error) *OmadaPortRuntime {
	t.Helper()
	ports := []OmadaSwitchPort{{SwitchMAC: "BB-11-22-33-44-55", Port: 8}}
	attachPortRuntime(ports, rows, err, time.Unix(1000, 0).UTC())
	if ports[0].Runtime == nil {
		t.Fatal("runtime not attached")
	}
	return ports[0].Runtime
}

// #428 — runtime facts are reported as-is and never turned into a claim about
// live traffic; missing, cached, reset and updated samples all stay raw.
func TestAttachPortRuntime(t *testing.T) {
	const row = `{"port":8,"switchMac":"bb:11:22:33:44:55","linkSpeed":0,"rxBytes":5000,"txBytes":9000,"rxErrors":0,"txErrors":2,"portStatus":{"linkStatus":1,"linkSpeed":3,"rxRate":0,"txRate":1200}}`
	t.Run("negotiated state is separate from configured Auto", func(t *testing.T) {
		rt := runtimeOf(t, []omadabackend.PortCounters{countersRow(t, row)}, nil)
		if rt.Status != "reported" || rt.LinkUp == nil || !*rt.LinkUp || rt.NegotiatedMbps == nil || *rt.NegotiatedMbps != 1000 {
			t.Fatalf("runtime = %+v", rt)
		}
		if rt.RxRateBps == nil || *rt.RxRateBps != 0 || rt.TxRateBps == nil || *rt.TxRateBps != 1200 || rt.TxErrors == nil || *rt.TxErrors != 2 {
			t.Fatalf("rates/errors = %+v", rt)
		}
		if rt.Source != "switch_port_counters" || !rt.SampledAt.Equal(time.Unix(1000, 0)) || !strings.Contains(rt.Caveat, "do not prove zero traffic") {
			t.Fatalf("provenance = %+v", rt)
		}
	})
	t.Run("missing fields are omitted, not zero", func(t *testing.T) {
		rt := runtimeOf(t, []omadabackend.PortCounters{countersRow(t, `{"port":8,"switchMac":"bb:11:22:33:44:55"}`)}, nil)
		out, _ := json.Marshal(rt)
		for _, key := range []string{"link_up", "negotiated_mbps", "reported_rx_bps", "rx_bytes", "tx_errors"} {
			if strings.Contains(string(out), key) {
				t.Errorf("%s fabricated in %s", key, out)
			}
		}
		if rt.Status != "reported" {
			t.Errorf("status = %q", rt.Status)
		}
	})
	t.Run("cached repeated sample is reported with no derived idle or rate", func(t *testing.T) {
		first := runtimeOf(t, []omadabackend.PortCounters{countersRow(t, row)}, nil)
		again := runtimeOf(t, []omadabackend.PortCounters{countersRow(t, row)}, nil)
		a, _ := json.Marshal(first)
		b, _ := json.Marshal(again)
		if string(a) != string(b) {
			t.Fatalf("identical samples must serialize identically:\n%s\n%s", a, b)
		}
		for _, banned := range []string{"idle", "mean_", "throughput", "delta"} {
			if strings.Contains(string(a), banned) {
				t.Errorf("derived %q claim in %s", banned, a)
			}
		}
	})
	t.Run("a decreasing or updated counter is passed through verbatim", func(t *testing.T) {
		lower := runtimeOf(t, []omadabackend.PortCounters{countersRow(t, `{"port":8,"switchMac":"bb:11:22:33:44:55","rxBytes":10,"portStatus":{"linkStatus":1}}`)}, nil)
		higher := runtimeOf(t, []omadabackend.PortCounters{countersRow(t, `{"port":8,"switchMac":"bb:11:22:33:44:55","rxBytes":90000,"portStatus":{"linkStatus":1}}`)}, nil)
		if *lower.RxBytes != 10 || *higher.RxBytes != 90000 {
			t.Fatalf("lower=%d higher=%d", *lower.RxBytes, *higher.RxBytes)
		}
	})
	t.Run("link down omits the negotiated speed", func(t *testing.T) {
		rt := runtimeOf(t, []omadabackend.PortCounters{countersRow(t, `{"port":8,"switchMac":"bb:11:22:33:44:55","portStatus":{"linkStatus":0,"linkSpeed":3}}`)}, nil)
		if rt.LinkUp == nil || *rt.LinkUp || rt.NegotiatedMbps != nil {
			t.Fatalf("runtime = %+v", rt)
		}
	})
	t.Run("no row, duplicate rows and a failed read are explicit", func(t *testing.T) {
		if rt := runtimeOf(t, nil, nil); rt.Status != "unavailable" || rt.Reason == "" || rt.LinkUp != nil {
			t.Errorf("missing row: %+v", rt)
		}
		dup := countersRow(t, row)
		if rt := runtimeOf(t, []omadabackend.PortCounters{dup, dup}, nil); rt.Status != "ambiguous" || rt.RxBytes != nil {
			t.Errorf("duplicate rows: %+v", rt)
		}
		if rt := runtimeOf(t, nil, errors.New("boom")); rt.Status != "unavailable" || !strings.Contains(rt.Reason, "could not be read") {
			t.Errorf("failed read: %+v", rt)
		}
	})
}

// The listing keeps working when the counters read fails, and carries the
// configured values next to the runtime block.
func TestListSwitchPortsAttachesRuntime(t *testing.T) {
	for _, tc := range []struct {
		name         string
		countersBody string
		countersCode int
		wantStatus   string
	}{
		{"reported", `{"totalRows":1,"data":[{"port":8,"switchMac":"bb:11:22:33:44:55","portStatus":{"linkStatus":1,"linkSpeed":3}}]}`, 200, "reported"},
		{"counters endpoint unsupported", ``, 404, "unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := omadaPortStateFresh()
			base := omadaPortBaseHandler(t, st)
			ts := omadaTestServer(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/openapi/v1/abc123/sites/s1/switches/ports/counters" {
					if tc.countersCode != 200 {
						w.WriteHeader(tc.countersCode)
						return
					}
					writeOmadaEnvelope(w, 0, tc.countersBody)
					return
				}
				base(w, r)
			})
			ports, err := NewOmadaService().ListSwitchPorts(context.Background(), omadaPortOpts(ts.URL), "bb:11:22:33:44:55")
			if err != nil || len(ports) != 1 {
				t.Fatalf("ports = %+v, %v", ports, err)
			}
			p := ports[0]
			if p.Runtime == nil || p.Runtime.Status != tc.wantStatus || p.LinkSpeedSource != omadabackend.LinkSpeedConfigured {
				t.Fatalf("port = %+v runtime = %+v", p, p.Runtime)
			}
		})
	}
}
