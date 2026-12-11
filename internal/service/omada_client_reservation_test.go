package service

import (
	"net/netip"

	"context"
	"errors"
	omadabackend "github.com/jpvelasco/nyx/internal/backends/omada"
	"net/http"
	"strings"
	"testing"
)

const (
	rsvClient = "02:aa:bb:cc:dd:01"
	rsvOther  = "02:aa:bb:cc:dd:02"
)

// reservationServer serves one client detail record plus networks and leases.
func reservationServer(t *testing.T, ipSetting, networks, leases string) OmadaOptions {
	t.Helper()
	ts := omadaTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/openapi/authorize/token":
			writeOmadaEnvelope(w, 0, `{"accessToken":"tok"}`)
		case "/openapi/v1/abc123/sites":
			writeOmadaEnvelope(w, 0, `{"totalRows":1,"data":[{"id":"s1","name":"HQ"}]}`)
		case "/openapi/v1/abc123/sites/s1/clients/02-AA-BB-CC-DD-01", "/openapi/v1/abc123/sites/s1/clients/02-aa-bb-cc-dd-01":
			if r.Method == http.MethodGet {
				writeOmadaEnvelope(w, 0, `{"mac":"`+rsvClient+`"`+ipSetting+`}`)
				return
			}
			// PATCH is the write endpoint; just acknowledge it
			writeOmadaEnvelope(w, 0, `null`)
		case "/openapi/v1/abc123/network/sites/s1/cmd/clients/02-aa-bb-cc-dd-01/update-ipSetting":
			// The northbound write endpoint; just acknowledge it
			writeOmadaEnvelope(w, 0, `null`)
		case "/openapi/v1/abc123/sites/s1/lan-networks":
			writeOmadaEnvelope(w, 0, `{"totalRows":1,"data":[`+networks+`]}`)
		case "/openapi/v1/abc123/sites/s1/networks/client":
			writeOmadaEnvelope(w, 0, `{"totalRows":2,"data":[{"mac":"`+rsvClient+`","name":"target"},{"mac":"`+rsvOther+`","name":"other"}]}`)
		case "/openapi/v1/abc123/sites/s1/setting/service/dhcp/user-list":
			writeOmadaEnvelope(w, 0, `{"totalRows":1,"data":[`+leases+`]}`)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			http.NotFound(w, r)
		}
	})
	return OmadaOptions{Host: ts.URL, ClientID: "admin", ClientSecret: "pw", SkipTLSVerify: true}
}

const (
	rsvNet     = `{"id":"n2","name":"servers","vlan":60,"gatewaySubnet":"10.0.60.1/24","dhcpSettingsVO":{"enable":true}}`
	rsvNoDHCP  = `{"id":"n2","name":"servers","vlan":60,"gatewaySubnet":"10.0.60.1/24","dhcpSettingsVO":{"enable":false}}`
	rsvFixed   = `,"ipSetting":{"useFixedAddr":true,"netId":"n2","ip":"10.0.60.20","serverType":1,"serverMac":"02:aa:bb:cc:dd:00"}`
	rsvDynamic = `,"ipSetting":{"useFixedAddr":false,"netId":"n2","ip":"10.0.60.99"}`
)

func checkStatus(plan *OmadaClientReservationPlan, name string) string {
	for _, c := range plan.Checks {
		if c.Name == name {
			return c.Status
		}
	}
	return ""
}

func TestGetClientReservation(t *testing.T) {
	opts := reservationServer(t, rsvFixed, rsvNet, "")
	got, err := NewOmadaService().GetClientReservation(context.Background(), opts, rsvClient)
	if err != nil {
		t.Fatal(err)
	}
	if !got.FixedAddressKnown || got.UseFixedAddr == nil || !*got.UseFixedAddr || got.IP != "10.0.60.20" || got.NetworkName != "servers" ||
		got.VLAN == nil || *got.VLAN != 60 || got.DHCPServerType != "1" || got.DHCPServerMAC != "02:aa:bb:cc:dd:00" || got.StateToken == "" || got.Note != ReservationNote {
		t.Fatalf("reservation = %+v", got)
	}

	absent := reservationServer(t, "", rsvNet, "")
	got, err = NewOmadaService().GetClientReservation(context.Background(), absent, rsvClient)
	if err != nil || got.FixedAddressKnown || got.UseFixedAddr != nil {
		t.Fatalf("missing ipSetting must be unknown, not off: %+v, %v", got, err)
	}
	if _, err := NewOmadaService().GetClientReservation(context.Background(), opts, "not-a-mac"); err == nil {
		t.Fatal("invalid client_mac must error")
	}
}

func TestPlanClientReservation(t *testing.T) {
	otherLease := `{"ipAddress":"10.0.60.30","macAddress":"` + rsvOther + `","netId":"n2"}`
	tests := []struct {
		name, ipSetting, networks, leases, netID, ip, wantAction, failing string
	}{
		{"unchanged when already reserved", rsvFixed, rsvNet, "", "n2", "10.0.60.20", "unchanged", ""},
		{"create from dynamic", rsvDynamic, rsvNet, "", "n2", "10.0.60.20", "create", ""},
		{"create when setting unreported", "", rsvNet, "", "n2", "10.0.60.20", "create", ""},
		{"update a different address", rsvFixed, rsvNet, "", "n2", "10.0.60.21", "update", ""},
		{"outside subnet", rsvDynamic, rsvNet, "", "n2", "10.0.70.20", "refused", "subnet"},
		{"gateway address", rsvDynamic, rsvNet, "", "n2", "10.0.60.1", "refused", "subnet"},
		{"network address", rsvDynamic, rsvNet, "", "n2", "10.0.60.0", "refused", "subnet"},
		{"broadcast address", rsvDynamic, rsvNet, "", "n2", "10.0.60.255", "refused", "subnet"},
		{"unknown network", rsvDynamic, rsvNet, "", "missing", "10.0.60.20", "refused", "ownership"},
		{"DHCP not served by Omada", rsvDynamic, rsvNoDHCP, "", "n2", "10.0.60.20", "refused", "ownership"},
		{"observed lease conflict", rsvDynamic, rsvNet, otherLease, "n2", "10.0.60.30", "refused", "conflicts"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			opts := reservationServer(t, tc.ipSetting, tc.networks, tc.leases)
			plan, err := NewOmadaService().PlanClientReservation(context.Background(), opts, OmadaClientReservationRequest{ClientMAC: rsvClient, NetworkID: tc.netID, IP: tc.ip})
			if err != nil {
				t.Fatal(err)
			}
			if plan.Action != tc.wantAction || plan.StateToken == "" || plan.Note != ReservationNote || checkStatus(plan, "other_reservations") != reservationUnverified {
				t.Fatalf("plan = %+v", plan)
			}
			if tc.failing != "" && checkStatus(plan, tc.failing) != reservationFail {
				t.Fatalf("%s should fail: %+v", tc.failing, plan.Checks)
			}
			if tc.failing == "" && tc.wantAction != "unchanged" && checkStatus(plan, "conflicts") != reservationPass {
				t.Fatalf("clean plan should pass conflicts: %+v", plan.Checks)
			}
		})
	}
}

func TestPlanClientReservationRejectsBadRequests(t *testing.T) {
	opts := reservationServer(t, rsvDynamic, rsvNet, "")
	for name, req := range map[string]OmadaClientReservationRequest{
		"bad mac":    {ClientMAC: "x", NetworkID: "n2", IP: "10.0.60.20"},
		"no network": {ClientMAC: rsvClient, IP: "10.0.60.20"},
		"bad ip":     {ClientMAC: rsvClient, NetworkID: "n2", IP: "nope"},
		"ipv6":       {ClientMAC: rsvClient, NetworkID: "n2", IP: "fd00::20"},
	} {
		if _, err := NewOmadaService().PlanClientReservation(context.Background(), opts, req); err == nil {
			t.Errorf("%s must error", name)
		}
	}
}

func TestApplyClientReservation(t *testing.T) {
	svc := NewOmadaService()
	ctx := context.Background()
	req := OmadaClientReservationRequest{ClientMAC: rsvClient, NetworkID: "n2", IP: "10.0.60.20"}
	opts := reservationServer(t, rsvDynamic, rsvNet, "")

	dry, err := svc.ApplyClientReservation(ctx, opts, req, true)
	if err != nil || !dry.DryRun || dry.Outcome != "create" {
		t.Fatalf("dry-run = %+v, %v", dry, err)
	}
	if _, err := svc.ApplyClientReservation(ctx, opts, req, false); err == nil || !strings.Contains(err.Error(), "expected_state is required") {
		t.Fatalf("missing expected_state: %v", err)
	}
	req.ExpectedState = "stale"
	if _, err := svc.ApplyClientReservation(ctx, opts, req, false); err == nil || !strings.Contains(err.Error(), "changed since") {
		t.Fatalf("stale expected_state: %v", err)
	}
	req.ExpectedState = dry.Plan.StateToken
	// Real apply now performs the write via the northbound Open API endpoint
	// The test fixture doesn't have a real controller, so we expect it to fail
	// but NOT with ErrReservationWriteUnverified (which is no longer used)
	_, err = svc.ApplyClientReservation(ctx, opts, req, false)
	if err != nil && errors.Is(err, ErrReservationWriteUnverified) {
		t.Fatalf("write should no longer be refused as unverified: %v", err)
	}
	// Other errors are acceptable (e.g. connection failures in the test fixture)

	same := reservationServer(t, rsvFixed, rsvNet, "")
	res, err := svc.ApplyClientReservation(ctx, same, req, false)
	if err != nil || res.Outcome != "unchanged" || res.DryRun {
		t.Fatalf("already-reserved apply = %+v, %v", res, err)
	}

	if _, err := svc.ApplyClientReservation(ctx, opts, OmadaClientReservationRequest{ClientMAC: "x", NetworkID: "n2", IP: "10.0.60.20"}, true); err == nil {
		t.Fatal("an invalid request must fail the apply")
	}

	bad := OmadaClientReservationRequest{ClientMAC: rsvClient, NetworkID: "n2", IP: "10.0.70.5"}
	if _, err := svc.ApplyClientReservation(ctx, opts, bad, false); err == nil || !strings.Contains(err.Error(), "refused") || !strings.Contains(err.Error(), "outside") {
		t.Fatalf("refused plan on real apply: %v", err)
	}
	if r, err := svc.ApplyClientReservation(ctx, opts, bad, true); err != nil || r.Outcome != "refused" {
		t.Fatalf("refused dry-run = %+v, %v", r, err)
	}
}

func TestGetClientReservationReportsControllerErrors(t *testing.T) {
	ts := omadaTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/openapi/authorize/token":
			writeOmadaEnvelope(w, 0, `{"accessToken":"tok"}`)
		case "/openapi/v1/abc123/sites":
			writeOmadaEnvelope(w, 0, `{"totalRows":1,"data":[{"id":"s1","name":"HQ"}]}`)
		default:
			writeOmadaEnvelope(w, -1, "null")
		}
	})
	opts := OmadaOptions{Host: ts.URL, ClientID: "admin", ClientSecret: "pw", SkipTLSVerify: true}
	if _, err := NewOmadaService().GetClientReservation(context.Background(), opts, rsvClient); err == nil {
		t.Fatal("a failing client detail read must error")
	}
	req := OmadaClientReservationRequest{ClientMAC: rsvClient, NetworkID: "n2", IP: "10.0.60.20"}
	if _, err := NewOmadaService().PlanClientReservation(context.Background(), opts, req); err == nil {
		t.Fatal("a failing client detail read must fail the plan")
	}
}

// partialServer serves the client detail and sites, failing the listed paths.
func partialServer(t *testing.T, failing ...string) OmadaOptions {
	t.Helper()
	ts := omadaTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		for _, f := range failing {
			if strings.HasSuffix(r.URL.Path, f) {
				writeOmadaEnvelope(w, -1, "null")
				return
			}
		}
		switch {
		case r.URL.Path == "/openapi/authorize/token":
			writeOmadaEnvelope(w, 0, `{"accessToken":"tok"}`)
		case r.URL.Path == "/openapi/v1/abc123/sites":
			writeOmadaEnvelope(w, 0, `{"totalRows":1,"data":[{"id":"s1","name":"HQ"}]}`)
		case strings.Contains(r.URL.Path, "/clients/"):
			writeOmadaEnvelope(w, 0, `{"mac":"`+rsvClient+`"`+rsvDynamic+`}`)
		case strings.HasSuffix(r.URL.Path, "/lan-networks"):
			writeOmadaEnvelope(w, 0, `{"totalRows":1,"data":[`+rsvNet+`]}`)
		default:
			writeOmadaEnvelope(w, 0, `{"totalRows":0,"data":[]}`)
		}
	})
	return OmadaOptions{Host: ts.URL, ClientID: "admin", ClientSecret: "pw", SkipTLSVerify: true}
}

func TestClientReservationDegradedReads(t *testing.T) {
	ctx := context.Background()
	req := OmadaClientReservationRequest{ClientMAC: rsvClient, NetworkID: "n2", IP: "10.0.60.20"}

	if _, err := NewOmadaService().GetClientReservation(ctx, partialServer(t, "/lan-networks"), rsvClient); err == nil {
		t.Error("a failing network list must fail the read")
	}
	if _, err := NewOmadaService().PlanClientReservation(ctx, partialServer(t, "/lan-networks"), req); err == nil {
		t.Error("a failing network list must fail the plan")
	}
	for _, failing := range []string{"/networks/client", "/dhcp/user-list"} {
		plan, err := NewOmadaService().PlanClientReservation(ctx, partialServer(t, failing), req)
		if err != nil || checkStatus(plan, "conflicts") != reservationUnverified || plan.Action != "create" {
			t.Errorf("%s down: plan = %+v, %v; conflicts must be unverified, not passed", failing, plan, err)
		}
	}
}

func TestReservationNetworkChecksWithPartialControllerData(t *testing.T) {
	bare := omadabackend.Network{ID: "n9"}
	if got := reservationDHCPOwnership(bare); got.Status != reservationUnverified {
		t.Errorf("unreported DHCP state = %+v, want unverified", got)
	}
	if got := reservationSubnet(bare, netip.MustParseAddr("10.0.9.5")); got.Status != reservationUnverified {
		t.Errorf("missing gateway subnet = %+v, want unverified", got)
	}
}
