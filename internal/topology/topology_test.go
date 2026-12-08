package topology

import (
	"strings"
	"testing"
)

// TestClassify is the table test for per-device NAT role classification.
func TestClassify(t *testing.T) {
	cases := []struct {
		name     string
		facts    DeviceFacts
		wantRole NatRole
	}{
		{"opnsense automatic mode", DeviceFacts{Provider: ProviderOpnsense, OutboundNatMode: "automatic"}, RoleNatRouter},
		{"opnsense hybrid mode", DeviceFacts{Provider: ProviderOpnsense, OutboundNatMode: "hybrid"}, RoleNatRouter},
		{"opnsense advanced mode", DeviceFacts{Provider: ProviderOpnsense, OutboundNatMode: "advanced"}, RoleNatRouter},
		{"opnsense disabled mode", DeviceFacts{Provider: ProviderOpnsense, OutboundNatMode: "disabled"}, RoleBridge},
		{"opnsense disabled mode with port forwards", DeviceFacts{Provider: ProviderOpnsense, OutboundNatMode: "disabled", PortForwardRules: 3}, RoleBridge},
		{"opnsense disabled mode with source nat rules", DeviceFacts{Provider: ProviderOpnsense, OutboundNatMode: "disabled", SourceNatRules: 2}, RoleIndeterminate},
		{"opnsense mode unreadable with source nat rules", DeviceFacts{Provider: ProviderOpnsense, SourceNatRules: 1}, RoleNatRouter},
		{"opnsense mode unreadable with no rules", DeviceFacts{Provider: ProviderOpnsense}, RoleUnknown},
		{"opnsense mode unreadable with port forwards only", DeviceFacts{Provider: ProviderOpnsense, PortForwardRules: 4}, RoleNatRouter},
		{"omada managed gateway", DeviceFacts{Provider: ProviderOmada, HasManagedGateway: true}, RoleNatRouter},
		{"omada managed gateway with port forwards", DeviceFacts{Provider: ProviderOmada, HasManagedGateway: true, PortForwardRules: 2, OneToOneRules: 1}, RoleNatRouter},
		{"omada no managed gateway no rules", DeviceFacts{Provider: ProviderOmada}, RoleUnknown},
		{"omada no managed gateway but rules present", DeviceFacts{Provider: ProviderOmada, PortForwardRules: 1}, RoleIndeterminate},
		{"unknown provider", DeviceFacts{Provider: "fortigate"}, RoleUnknown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			role, evidence := Classify(tc.facts)
			if role != tc.wantRole {
				t.Fatalf("role = %q, want %q (evidence: %v)", role, tc.wantRole, evidence)
			}
			if len(evidence) == 0 {
				t.Errorf("evidence empty for %q — every verdict must carry printable evidence", tc.name)
			}
		})
	}
}

// TestIsRole is the gate for role-based expected values: only the
// classifiable roles qualify — an unknown mode is key drift, not a role.
func TestIsRole(t *testing.T) {
	cases := []struct {
		value string
		want  bool
	}{
		{"nat_router", true},
		{"bridge", true},
		{"indeterminate", true},
		{"unknown", false},
		{"", false},
		{"automatic", false},
		{"fortigate", false},
	}
	for _, tc := range cases {
		t.Run(tc.value, func(t *testing.T) {
			if got := IsRole(tc.value); got != tc.want {
				t.Errorf("IsRole(%q) = %v, want %v", tc.value, got, tc.want)
			}
		})
	}
}

// TestBuildReportRisk is the table test for the site-level double-NAT verdict.
func TestBuildReportRisk(t *testing.T) {
	cases := []struct {
		name     string
		facts    []DeviceFacts
		wantRisk DoubleNatRisk
	}{
		{"two routers", []DeviceFacts{
			{Provider: ProviderOmada, HasManagedGateway: true},
			{Provider: ProviderOpnsense, OutboundNatMode: "automatic"},
		}, RiskDouble},
		{"two routers but one is a LAN client", []DeviceFacts{
			{Provider: ProviderOmada, HasManagedGateway: true},
			{Provider: ProviderOpnsense, OutboundNatMode: "automatic", DefaultRouteViaManagedGateway: true, RoutedForwarding: true},
		}, RiskMultipleConfigured},
		{"omada router plus transparent opnsense", []DeviceFacts{
			{Provider: ProviderOmada, HasManagedGateway: true},
			{Provider: ProviderOpnsense, OutboundNatMode: "disabled"},
		}, RiskNone},
		{"single omada router", []DeviceFacts{
			{Provider: ProviderOmada, HasManagedGateway: true},
		}, RiskNone},
		{"router plus indeterminate", []DeviceFacts{
			{Provider: ProviderOmada, HasManagedGateway: true},
			{Provider: ProviderOpnsense, OutboundNatMode: "disabled", SourceNatRules: 1},
		}, RiskDouble},
		{"router plus downstream indeterminate", []DeviceFacts{
			{Provider: ProviderOmada, HasManagedGateway: true},
			{Provider: ProviderOpnsense, OutboundNatMode: "disabled", SourceNatRules: 1, DefaultRouteViaManagedGateway: true, RoutedForwarding: true},
		}, RiskMultipleConfigured},
		{"indeterminate only", []DeviceFacts{
			{Provider: ProviderOpnsense, OutboundNatMode: "disabled", SourceNatRules: 1},
		}, RiskIndeterminate},
		{"two indeterminates", []DeviceFacts{
			{Provider: ProviderOmada, PortForwardRules: 1},
			{Provider: ProviderOpnsense, OutboundNatMode: "disabled", SourceNatRules: 1},
		}, RiskIndeterminate},
		{"all unknown", []DeviceFacts{
			{Provider: ProviderOpnsense},
			{Provider: ProviderOmada},
		}, RiskIndeterminate},
		{"unknown only", []DeviceFacts{
			{Provider: ProviderOpnsense},
		}, RiskIndeterminate},
		{"router plus unknown", []DeviceFacts{
			{Provider: ProviderOmada, HasManagedGateway: true},
			{Provider: ProviderOpnsense},
		}, RiskDouble},
		{"bridge plus unknown", []DeviceFacts{
			{Provider: ProviderOpnsense, OutboundNatMode: "disabled"},
			{Provider: ProviderOmada},
		}, RiskIndeterminate},
		{"empty", []DeviceFacts{}, RiskNone},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rep := BuildReport(tc.facts)
			if rep.Risk != tc.wantRisk {
				t.Fatalf("risk = %q (reason %q), want %q", rep.Risk, rep.Reason, tc.wantRisk)
			}
			if rep.Reason == "" {
				t.Errorf("reason empty for risk %q", rep.Risk)
			}
			if len(rep.Devices) != len(tc.facts) {
				t.Errorf("devices = %d, want %d", len(rep.Devices), len(tc.facts))
			}
		})
	}
}

// TestBuildReportRisk_DownstreamReason states that extra NAT-configured
// devices off the egress path produce multiple_nat_configured, not a
// path-claiming double_nat message.
func TestBuildReportRisk_DownstreamReason(t *testing.T) {
	rep := BuildReport([]DeviceFacts{
		{Provider: ProviderOmada, HasManagedGateway: true},
		{Provider: ProviderOpnsense, OutboundNatMode: "automatic", DefaultRouteViaManagedGateway: true, RoutedForwarding: true},
	})
	if rep.Risk != RiskMultipleConfigured {
		t.Fatalf("risk = %q, want %q", rep.Risk, RiskMultipleConfigured)
	}
	if !strings.Contains(rep.Reason, "egress path") {
		t.Errorf("reason %q should explain the devices are not on the same egress path", rep.Reason)
	}
	if strings.Contains(rep.Reason, "will be rewritten more than once") {
		t.Errorf("reason %q still claims a path rewrite", rep.Reason)
	}
}

// TestClassify_DownstreamEvidence tags a LAN-side device so the operator
// can see why it was excluded from the egress verdict.
func TestClassify_DownstreamEvidence(t *testing.T) {
	_, evidence := Classify(DeviceFacts{
		Provider:                      ProviderOpnsense,
		OutboundNatMode:               "automatic",
		DefaultRouteViaManagedGateway: true, RoutedForwarding: true,
	})
	joined := strings.Join(evidence, " ")
	if !strings.Contains(joined, "LAN client") {
		t.Errorf("evidence %v should note the device is a LAN client, not an egress hop", evidence)
	}
}

// TestClassify_ConfigOnlyEvidence distinguishes factory-default outbound
// NAT from observed NAT rules so a config-only nat_router is not read as
// a hot-path rewrite.
func TestClassify_ConfigOnlyEvidence(t *testing.T) {
	_, evidence := Classify(DeviceFacts{
		Provider:        ProviderOpnsense,
		OutboundNatMode: "automatic",
	})
	joined := strings.Join(evidence, " ")
	if !strings.Contains(joined, "config-only") {
		t.Errorf("evidence %v should tag a default outbound-NAT mode with no rules as config-only", evidence)
	}
}

// TestReportEvidenceNeverLeaksPII guards the PII boundary: classification
// evidence must be generic — the facts carry no hostnames or IPs, and the
// evidence text must not invent any.
func TestReportEvidenceNeverLeaksPII(t *testing.T) {
	rep := BuildReport([]DeviceFacts{
		{Provider: ProviderOmada, HasManagedGateway: true, PortForwardRules: 3, OneToOneRules: 1},
		{Provider: ProviderOpnsense, OutboundNatMode: "automatic", SourceNatRules: 2},
	})
	joined := ""
	for _, d := range rep.Devices {
		joined += strings.Join(d.Evidence, " ") + " "
	}
	joined += rep.Reason
	for _, leak := range []string{"10.", "192.168.", "172.16.", "wan1", "myhost"} {
		if strings.Contains(joined, leak) {
			t.Errorf("report text contains %q: %q", leak, joined)
		}
	}
}

// TestBuildReportOnPathFlags pins the egress-path membership the
// port-forward playbook selects NAT owners from (#140): a downstream
// device reports on_path=false while the on-path gateway reports true.
func TestBuildReportOnPathFlags(t *testing.T) {
	rep := BuildReport([]DeviceFacts{
		{Provider: ProviderOmada, HasManagedGateway: true},
		{Provider: ProviderOpnsense, OutboundNatMode: "automatic", DefaultRouteViaManagedGateway: true, RoutedForwarding: true},
	})
	var gateway, downstream *DeviceReport
	for i := range rep.Devices {
		switch rep.Devices[i].Provider {
		case ProviderOmada:
			gateway = &rep.Devices[i]
		case ProviderOpnsense:
			downstream = &rep.Devices[i]
		}
	}
	if gateway == nil || downstream == nil {
		t.Fatalf("expected both devices in the report, got %+v", rep.Devices)
	}
	if !gateway.OnPath {
		t.Error("the managed gateway is on the egress path")
	}
	if downstream.OnPath {
		t.Error("a LAN-side appliance is not on the egress path")
	}
}

// TestPlacement pins when a management default route proves a device is
// off the egress path (#427): only when the device is observed routing. A
// bridged device, or one whose forwarding mode is unobserved, keeps its
// placement unknown.
func TestPlacement(t *testing.T) {
	for _, tc := range []struct {
		name  string
		facts DeviceFacts
		want  PathPlacement
	}{
		{"no route evidence", DeviceFacts{}, PathOn},
		{"routed behind the managed gateway", DeviceFacts{DefaultRouteViaManagedGateway: true, RoutedForwarding: true}, PathOff},
		{"bridged or unobserved forwarding", DeviceFacts{DefaultRouteViaManagedGateway: true}, PathUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.facts.Placement(); got != tc.want {
				t.Errorf("Placement() = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestBuildReportUnknownPlacement: a NAT-configured device whose management
// route points at the managed gateway but whose forwarding is not observed
// as routed must not be classified off-path (#427). The verdict stays
// indeterminate, the path claim stays explicit, and the device is not
// reported on_path.
func TestBuildReportUnknownPlacement(t *testing.T) {
	rep := BuildReport([]DeviceFacts{
		{Provider: ProviderOmada, HasManagedGateway: true},
		{Provider: ProviderOpnsense, OutboundNatMode: "automatic", DefaultRouteViaManagedGateway: true},
	})
	if rep.Risk != RiskIndeterminate {
		t.Fatalf("risk = %q, want %q; reason: %s", rep.Risk, RiskIndeterminate, rep.Reason)
	}
	if !strings.Contains(rep.Reason, "placement") {
		t.Errorf("reason %q should say path placement is unproven", rep.Reason)
	}
	opn := rep.Devices[1]
	if opn.Placement != PathUnknown || opn.OnPath {
		t.Errorf("opnsense placement = %q on_path = %v, want unknown/false", opn.Placement, opn.OnPath)
	}
	if joined := strings.Join(opn.Evidence, " "); !strings.Contains(joined, "does not establish") {
		t.Errorf("evidence %v should say the management route does not establish placement", opn.Evidence)
	}
	if rep.Devices[0].Placement != PathOn || !rep.Devices[0].OnPath {
		t.Errorf("gateway = %+v, want on_path", rep.Devices[0])
	}
}

// TestBuildReportPlacementDoesNotHideDoubleNAT: unknown placement never
// downgrades a proven on-path double NAT, and a routed off-path device
// keeps the multiple_nat_configured verdict.
func TestBuildReportPlacementDoesNotHideDoubleNAT(t *testing.T) {
	rep := BuildReport([]DeviceFacts{
		{Provider: ProviderOmada, HasManagedGateway: true},
		{Provider: ProviderOpnsense, OutboundNatMode: "automatic"},
	})
	if rep.Risk != RiskDouble {
		t.Errorf("risk = %q, want %q", rep.Risk, RiskDouble)
	}
}

// TestBuildReportDisabledNatUnknownPlacement: a bridge-mode device with no
// NAT configured and unknown placement adds no NAT claim, so the verdict
// stays none.
func TestBuildReportDisabledNatUnknownPlacement(t *testing.T) {
	rep := BuildReport([]DeviceFacts{
		{Provider: ProviderOmada, HasManagedGateway: true},
		{Provider: ProviderOpnsense, OutboundNatMode: "disabled", DefaultRouteViaManagedGateway: true},
	})
	if rep.Risk != RiskNone {
		t.Errorf("risk = %q, want %q; reason: %s", rep.Risk, RiskNone, rep.Reason)
	}
}
