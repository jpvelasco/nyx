package omada

import (
	"encoding/json"
	"testing"
)

func decodeCounters(t *testing.T, body string) PortCounters {
	t.Helper()
	var p PortCounters
	if err := json.Unmarshal([]byte(body), &p); err != nil {
		t.Fatal(err)
	}
	return p
}

// #428 — Runtime is the single owner of counters-to-operational mapping.
func TestPortCountersRuntime(t *testing.T) {
	u := func(v uint64) *uint64 { return &v }
	for _, tc := range []struct {
		name, body string
		link       *bool
		mbps       *int
		rx, tx     *uint64 // reported rates
		rxB, rxErr *uint64
	}{
		{name: "configured Auto with negotiated runtime", body: `{"port":1,"linkSpeed":0,"portStatus":{"linkStatus":1,"linkSpeed":3}}`, link: bp(true), mbps: ip(1000)},
		{name: "link down reports no negotiated speed", body: `{"port":1,"linkSpeed":0,"portStatus":{"linkStatus":0,"linkSpeed":3}}`, link: bp(false)},
		{name: "unknown speed code is not guessed", body: `{"port":1,"portStatus":{"linkStatus":1,"linkSpeed":9}}`, link: bp(true)},
		{name: "unknown link code is not guessed", body: `{"port":1,"portStatus":{"linkStatus":7,"linkSpeed":3}}`},
		{name: "missing portStatus leaves everything unknown", body: `{"port":1,"linkSpeed":0}`},
		{name: "explicit zero rate is kept distinct from missing", body: `{"port":1,"portStatus":{"linkStatus":1,"linkSpeed":2,"txRate":0}}`, link: bp(true), mbps: ip(100), tx: u(0)},
		{name: "counters pass through verbatim, including a decrease", body: `{"port":1,"rxBytes":10,"rxErrors":0,"portStatus":{"linkStatus":1}}`, link: bp(true), rxB: u(10), rxErr: u(0)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := decodeCounters(t, tc.body).Runtime()
			if !sameBool(r.LinkUp, tc.link) || !sameInt(r.NegotiatedMbps, tc.mbps) || !sameU(r.RxRate, tc.rx) || !sameU(r.TxRate, tc.tx) || !sameU(r.RxBytes, tc.rxB) || !sameU(r.RxErrors, tc.rxErr) {
				t.Fatalf("runtime = %+v", r)
			}
		})
	}
}

func bp(v bool) *bool { return &v }

func sameBool(a, b *bool) bool { return (a == nil) == (b == nil) && (a == nil || *a == *b) }

func sameU(a, b *uint64) bool { return (a == nil) == (b == nil) && (a == nil || *a == *b) }
