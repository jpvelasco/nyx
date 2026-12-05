package service

import (
	"context"
	"strings"
	"testing"

	backend "github.com/jpvelasco/nyx/internal/backends/omada"
)

func TestPortObservationEffectiveMembership(t *testing.T) {
	profiles := []backend.LanProfile{{ID: "all", NativeNetworkID: "n1", TagNetworkIDs: []string{"n2"}}}
	port := backend.SwitchPort{Port: 1, ProfileID: "all", ProfileOverride: true}
	names := map[string]string{"n1": "trusted", "n2": "gaming"}
	unknown := portObservation(port, profiles, names)
	if unknown.MembershipSource != "unknown" || unknown.NativeNetwork != "" || unknown.Tagged != nil {
		t.Fatalf("unresolved override reported effective membership: %+v", unknown)
	}

	port.Membership = &backend.PortMembership{Native: "n1", Tagged: []string{}, Untagged: []string{"n1"}, Source: "switch networks"}
	observed := portObservation(port, profiles, names)
	if observed.MembershipSource != "switch networks" || observed.NativeNetwork != "trusted" || len(observed.Tagged) != 0 {
		t.Fatalf("override not reflected in observation: %+v", observed)
	}
}

func TestPlanAcceptsImplicitNativeUntagged(t *testing.T) {
	port := backend.SwitchPort{Port: 1, SwitchMAC: "02:aa:bb:cc:dd:02", ProfileID: "access", ProfileOverride: true,
		Membership: &backend.PortMembership{Native: "n1", Tagged: []string{}, Untagged: []string{}, Source: "switch networks"}}
	profiles := []backend.LanProfile{{ID: "access", NativeNetworkID: "n1", TagNetworkIDs: []string{}, UntagNetworkIDs: []string{"n1"}}}
	plan, _, _, err := planPortFromState("site", OmadaPortProfileRequest{SwitchMAC: port.SwitchMAC, Port: 1, Native: "trusted"},
		[]backend.SwitchPort{port}, profiles, []backend.Network{{ID: "n1", Name: "trusted"}})
	if err != nil || plan.Outcome != "unchanged" {
		t.Fatalf("native-only membership was not recognized: plan=%+v error=%v", plan, err)
	}
}

func TestSwitchIsolationIsNotLANIsolation(t *testing.T) {
	port := backend.SwitchPort{Port: 1, ProfileOverride: true, Membership: &backend.PortMembership{
		Native: "n1", Tagged: []string{}, Untagged: []string{"n1"},
		Source: "switch networks", SwitchIsolation: map[string]bool{"n1": true},
	}}
	observation := portObservation(port, nil, map[string]string{"n1": "trusted"})
	if !observation.SwitchNetworkIsolation["n1"] {
		t.Fatal("switch-scoped isolation was not preserved")
	}
	report := &OmadaDHCPPathReport{Port: observation, LANs: []OmadaNetwork{{Name: "trusted"}}}
	if strings.Contains(strings.Join(dhcpPathVerdicts(report), " "), "isolated") {
		t.Fatal("switch isolation was misreported as LAN isolation")
	}
}

func TestPlanPortRejectsUnknownEffectiveMembership(t *testing.T) {
	ports := []backend.SwitchPort{{Port: 1, SwitchMAC: "02:aa:bb:cc:dd:02", ProfileID: "all", ProfileOverride: true}}
	profiles := []backend.LanProfile{{ID: "all", NativeNetworkID: "n1", UntagNetworkIDs: []string{"n1"}}}
	nets := []backend.Network{{ID: "n1", Name: "trusted"}}
	_, _, _, err := planPortFromState("site", OmadaPortProfileRequest{SwitchMAC: ports[0].SwitchMAC, Port: 1, Native: "trusted"}, ports, profiles, nets)
	if err == nil {
		t.Fatal("unknown effective membership must not authorize a plan")
	}
}

func TestDHCPPathReportsUnknownMembership(t *testing.T) {
	report := composeDHCPPath(dhcpPathFacts{
		switchMAC: "02:aa:bb:cc:dd:02",
		port:      1,
		ports:     []OmadaSwitchPort{{Port: 1, SwitchMAC: "02:aa:bb:cc:dd:02", MembershipSource: "unknown"}},
	})
	if len(report.Verdicts) == 0 || !strings.Contains(strings.Join(report.Verdicts, " "), "membership") {
		t.Fatalf("unknown membership not reported: %v", report.Verdicts)
	}

}

func TestFilteredPortsSkipOtherSwitchMembershipReads(t *testing.T) {
	st := omadaPortStateFresh()
	st.Port1Override = true
	ts := omadaTestServer(t, omadaPortBaseHandler(t, st))
	ports, err := NewOmadaService().ListSwitchPorts(context.Background(), omadaPortOpts(ts.URL), "bb:11:22:33:44:55")
	if err != nil || len(ports) != 1 {
		t.Fatalf("filtered ports = %+v, error %v", ports, err)
	}
}

func TestOverrideObservationAndPlanUseEffectiveMembership(t *testing.T) {
	st := omadaPortStateFresh()
	st.Port8Override = true
	st.PortProfiles[8] = "P3"
	ts := omadaTestServer(t, omadaPortBaseHandler(t, st))
	service := NewOmadaService()
	opts := omadaPortOpts(ts.URL)
	ports, err := service.ListSwitchPorts(context.Background(), opts, "bb:11:22:33:44:55")
	if err != nil || len(ports) != 1 || ports[0].NativeNetwork != "trusted" || len(ports[0].Tagged) != 0 || ports[0].MembershipSource != "switch networks" {
		t.Fatalf("effective port observation = %+v, error %v", ports, err)
	}
	plan, err := service.PlanPort(context.Background(), opts, OmadaPortProfileRequest{SwitchMAC: "bb:11:22:33:44:55", Port: 8, Native: "trusted"})
	if err != nil || plan.Outcome != "unchanged" {
		t.Fatalf("effective membership plan = %+v, error %v", plan, err)
	}
}

func TestApplyPortRejectsOverrideRebind(t *testing.T) {
	for _, missing := range []bool{false, true} {
		st := omadaPortStateFresh()
		st.Port8Override = !missing
		st.Port8OverrideMissing = missing
		ts := omadaTestServer(t, omadaPortBaseHandler(t, st))
		for _, dryRun := range []bool{true, false} {
			_, err := NewOmadaService().ApplyPortProfile(context.Background(), omadaPortOpts(ts.URL),
				OmadaPortProfileRequest{SwitchMAC: "bb:11:22:33:44:55", Port: 8, Native: "media"}, dryRun)
			if err == nil || !strings.Contains(err.Error(), "override") {
				t.Fatalf("missing=%v dry_run=%v: expected override safety error, got %v", missing, dryRun, err)
			}
			if st.PortProfiles[8] != "P1" {
				t.Fatal("override port was rebound")
			}
		}
	}
}
