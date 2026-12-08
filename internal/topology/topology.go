// Package topology derives a device's NAT role and a site-level double-NAT
// assessment from facts observed through the provider APIs. It is pure: no
// network I/O, no credentials, and no live hostnames/IPs — so it can be
// unit-tested exhaustively and its output is safe to print.
//
// The motivating case: an Omada gateway (which source-NATs its LANs) sits
// upstream of an OPNsense box that is meant to be a transparent proxy. If the
// OPNsense box is also source-NATing, outbound traffic is rewritten twice
// (double NAT). This package exists so the CLI/MCP can read the facts and
// reason about the topology instead of the operator eyeballing it.
package topology

import (
	"strconv"
	"strings"
)

// NatRole is the classification of how one device participates in source NAT.
type NatRole string

const (
	// RoleNatRouter: the device performs source NAT — it is a router with a
	// private LAN behind it and a public-facing upstream.
	RoleNatRouter NatRole = "nat_router"

	// RoleBridge: the device is transparent for outbound traffic — it does
	// not source-NAT (e.g. OPNsense in line with source NAT disabled, or
	// bridged).
	RoleBridge NatRole = "bridge"

	// RoleUnknown: not enough observed facts to classify the device.
	RoleUnknown NatRole = "unknown"

	// RoleIndeterminate: the observed facts conflict (e.g. automatic source
	// NAT is disabled but explicit source-NAT rules exist).
	RoleIndeterminate NatRole = "indeterminate"
)

// NatMode constants for the OPNsense outbound (source) NAT mode, as read from
// /api/firewall/source_nat/get (filter.general.snat_mode selected-map).
const (
	NatModeAutomatic = "automatic"
	NatModeHybrid    = "hybrid"
	NatModeAdvanced  = "advanced"
	NatModeDisabled  = "disabled"
)

// Provider names used in facts and reports. They are stable strings, not the
// live controller model or ID.
const (
	ProviderOmada    = "omada"
	ProviderOpnsense = "opnsense"
)

// DeviceFacts holds the NAT-relevant observations for one device. Only
// fields that the provider APIs expose are populated; the rest stay at their
// zero value. No IPs, MACs, hostnames, or controller identifiers.
type DeviceFacts struct {
	Provider string // ProviderOmada | ProviderOpnsense

	// OutboundNatMode is the OPNsense outbound (source) NAT mode. Empty for
	// providers that do not expose it (e.g. Omada).
	OutboundNatMode string

	// SourceNatRules is the count of explicit source-NAT rules on the device.
	SourceNatRules int

	// PortForwardRules is the count of destination-NAT (port-forward) rules.
	PortForwardRules int

	// OneToOneRules is the count of one-to-one NAT rules.
	OneToOneRules int

	// HasManagedGateway reports whether the site has a managed gateway device
	// (Omada). A managed gateway is a router that source-NATs its LANs.
	HasManagedGateway bool

	// DefaultRouteViaManagedGateway is true when this device's default
	// route points at the managed gateway. For a routed device that makes
	// it a LAN client; for a bridged one it is management-plane evidence
	// only. The comparison happens in the service layer; addresses never
	// enter these facts.
	DefaultRouteViaManagedGateway bool

	// RoutedForwarding is true only when the service observed that the
	// device routes rather than bridges. The zero value (bridged, or the
	// bridge inventory was unreadable) keeps path placement unproven.
	RoutedForwarding bool
}

// PathPlacement is how confidently a device is placed on the inferred
// egress path.
type PathPlacement string

const (
	// PathOn: no evidence places the device behind the managed gateway.
	PathOn PathPlacement = "on_path"
	// PathOff: the device routes and its default route points at the
	// managed gateway, so it is a LAN client, not an egress hop.
	PathOff PathPlacement = "off_path"
	// PathUnknown: a management route points at the managed gateway but
	// the device is bridged (or its forwarding mode is unobserved), so
	// neither inline nor off-path placement is established.
	PathUnknown PathPlacement = "unknown"
)

// Placement derives path placement from the route and forwarding facts.
func (f DeviceFacts) Placement() PathPlacement {
	return PlacementFor(f.DefaultRouteViaManagedGateway, f.RoutedForwarding)
}

// PlacementFor is Placement over the two facts it needs, for callers that
// observe them separately.
func PlacementFor(routeViaManagedGateway, routed bool) PathPlacement {
	switch {
	case !routeViaManagedGateway:
		return PathOn
	case routed:
		return PathOff
	default:
		return PathUnknown
	}
}

// explicitNatReports counts the explicit NAT rules and reports the breakdown.
func (f DeviceFacts) explicitNatReports() string {
	parts := []string{}
	if f.SourceNatRules > 0 {
		parts = append(parts, strconv.Itoa(f.SourceNatRules)+" source-NAT rule(s)")
	}
	if f.PortForwardRules > 0 {
		parts = append(parts, strconv.Itoa(f.PortForwardRules)+" port-forward rule(s)")
	}
	if f.OneToOneRules > 0 {
		parts = append(parts, strconv.Itoa(f.OneToOneRules)+" one-to-one rule(s)")
	}
	if len(parts) == 0 {
		return "no explicit NAT rules"
	}
	return strings.Join(parts, ", ")
}

// IsRole reports whether s names one of the classifiable NatRole values
// (nat_router, bridge, indeterminate). It is the gate for expected values
// that ask for a classification rather than an outbound-mode equality or
// the "unknown"/"present" specials. RoleUnknown is excluded: a missing
// mode is key drift, not a classifiable role.
func IsRole(s string) bool {
	switch NatRole(s) {
	case RoleNatRouter, RoleBridge, RoleIndeterminate:
		return true
	}
	return false
}

// Classify derives the NAT role of a single device from its observed facts.
// It returns the role and a short evidence trail (safe to print).
//
// The decisive signal for a device that exposes it is the outbound (source)
// NAT mode: a NAT-generating mode makes it a router, "disabled" makes it
// transparent for outbound traffic. Explicit source-NAT rules override a
// "disabled" mode (they still rewrite sources), which is the indeterminate
// case. When no mode is exposed, rule counts and managed-gateway presence
// stand in.
func Classify(f DeviceFacts) (NatRole, []string) {
	var role NatRole
	var evidence []string
	switch f.Provider {
	case ProviderOpnsense:
		role, evidence = classifyOpnsense(f)
	case ProviderOmada:
		role, evidence = classifyOmada(f)
	default:
		role, evidence = RoleUnknown, []string{"unknown provider: cannot classify"}
	}
	switch f.Placement() {
	case PathOff:
		evidence = append(evidence, "WAN default gateway points at the managed gateway (LAN client, not an egress hop)")
	case PathUnknown:
		evidence = append(evidence, "default route points at the managed gateway, but it does not establish path placement for a bridged or unobserved-forwarding device")
	}
	return role, evidence
}

func classifyOpnsense(f DeviceFacts) (NatRole, []string) {
	switch f.OutboundNatMode {
	case "":
		// Could not read the mode — fall back to rule evidence.
		switch {
		case f.SourceNatRules > 0:
			return RoleNatRouter, []string{"outbound NAT mode unavailable", f.explicitNatReports()}
		case f.SourceNatRules == 0 && f.PortForwardRules == 0 && f.OneToOneRules == 0:
			return RoleUnknown, []string{"outbound NAT mode unavailable and no NAT rules observed"}
		default:
			// Only destination NAT (port forwards / one-to-one) and no source
			// NAT: the device does not double-NAT outbound, but it is a NAT
			// appliance, so report it as a router with the caveat.
			return RoleNatRouter, []string{"outbound NAT mode unavailable", f.explicitNatReports()}
		}

	case NatModeDisabled:
		if f.SourceNatRules > 0 {
			return RoleIndeterminate, []string{
				"outbound NAT mode is disabled but " + strconv.Itoa(f.SourceNatRules) + " explicit source-NAT rule(s) exist",
			}
		}
		evidence := []string{"outbound NAT mode is disabled (no automatic source NAT)"}
		if f.explicitNatReports() != "no explicit NAT rules" {
			evidence = append(evidence, f.explicitNatReports())
		}
		return RoleBridge, evidence

	default:
		// automatic / hybrid / advanced (or an unrecognised value that is not
		// "disabled" — treated conservatively as NATing).
		evidence := []string{"outbound NAT mode is " + f.OutboundNatMode + " (generates source NAT)"}
		if f.explicitNatReports() != "no explicit NAT rules" {
			evidence = append(evidence, f.explicitNatReports())
		} else {
			evidence = append(evidence, "config-only: no explicit NAT rules observed")
		}
		return RoleNatRouter, evidence
	}
}

func classifyOmada(f DeviceFacts) (NatRole, []string) {
	if !f.HasManagedGateway {
		if f.PortForwardRules > 0 || f.OneToOneRules > 0 || f.SourceNatRules > 0 {
			// NAT rules with no managed gateway: a third-party gateway is
			// likely doing NAT, but we cannot confirm the role.
			return RoleIndeterminate, []string{"no managed gateway observed", f.explicitNatReports()}
		}
		return RoleUnknown, []string{"no managed gateway and no NAT rules observed"}
	}
	// A managed Omada gateway is a router that source-NATs its LANs.
	evidence := []string{"managed gateway present (routes and source-NATs its LANs)"}
	if f.explicitNatReports() != "no explicit NAT rules" {
		evidence = append(evidence, f.explicitNatReports())
	}
	return RoleNatRouter, evidence
}

// DoubleNatRisk is the site-level verdict: when two NAT devices sit in the
// path of the same LANs, outbound traffic is rewritten more than once and
// remote reachability (and, where relevant, reverse connectivity) breaks.
type DoubleNatRisk string

const (
	// RiskNone: at most one device in the observed path performs source NAT.
	RiskNone DoubleNatRisk = "none"

	// RiskDouble: two or more devices in the observed path perform source
	// NAT (or an indeterminate device may be one).
	RiskDouble DoubleNatRisk = "double_nat"

	// RiskMultipleConfigured: two or more devices have source-NAT
	// configured, but they are not on the same inferred egress path
	// (e.g. a LAN-side appliance whose WAN points at the managed gateway).
	RiskMultipleConfigured DoubleNatRisk = "multiple_nat_configured"

	// RiskIndeterminate: the facts cannot rule double NAT in or out.
	RiskIndeterminate DoubleNatRisk = "indeterminate"
)

// Report is the topology assessment of the observed devices.
type Report struct {
	Devices []DeviceReport `json:"devices"`
	// Risk is the double-NAT verdict for the site as a whole.
	Risk DoubleNatRisk `json:"risk"`
	// Reason explains the risk verdict in plain, printable terms.
	Reason string `json:"reason"`
}

// DeviceReport is the classified role of one device plus its evidence.
type DeviceReport struct {
	Provider string  `json:"provider"`
	Role     NatRole `json:"role"`
	// OnPath reports whether the device is established on the inferred
	// egress path (a LAN-side appliance whose WAN points at the managed
	// gateway is a downstream client, not an egress NAT). It is false for
	// unknown placement: absence of proof is not a path claim either way.
	// Consumers like the port-forward playbook select the NAT owner from
	// on-path devices only.
	OnPath bool `json:"on_path"`
	// Placement carries the confidence behind OnPath.
	Placement PathPlacement `json:"placement"`
	Evidence  []string      `json:"evidence"`
}

// SetPlacement records a placement and keeps OnPath consistent with it.
func (d *DeviceReport) SetPlacement(p PathPlacement) {
	d.Placement = p
	d.OnPath = p == PathOn
}

// BuildReport classifies every device and derives the site's double-NAT risk.
// The risk is "double_nat" only when two or more devices on the inferred
// egress path would source-NAT the same traffic. A routed device whose WAN
// default gateway points at the managed gateway is a LAN client and is
// excluded from the path count; a bridged one with the same route is
// unplaced, and NAT configured on it yields "indeterminate" rather than a
// path claim either way; extra NAT-configured devices off the path yield
// "multiple_nat_configured" instead of a path-claiming double_nat. An
// on-path indeterminate or unobserved (unknown) device still counts as a
// potential second NAT point (conservative); unknowns alone yield
// "indeterminate" — missing facts never read as a confirmed non-NAT device.
func BuildReport(facts []DeviceFacts) *Report {
	rep := &Report{Devices: make([]DeviceReport, 0, len(facts))}
	var path, off, unplaced natCounts
	for _, f := range facts {
		role, evidence := Classify(f)
		device := DeviceReport{Provider: f.Provider, Role: role, Evidence: evidence}
		device.SetPlacement(f.Placement())
		rep.Devices = append(rep.Devices, device)
		switch device.Placement {
		case PathOff:
			off.add(role)
		case PathUnknown:
			unplaced.add(role)
		default:
			path.add(role)
		}
	}
	switch {
	case path.nats >= 2:
		rep.Risk = RiskDouble
		rep.Reason = strconv.Itoa(path.nats) + " observed devices on the egress path perform source NAT; outbound traffic will be rewritten more than once"
	case path.nats == 1 && (path.indets > 0 || path.unknowns > 0):
		rep.Risk = RiskDouble
		rep.Reason = "one device on the egress path performs source NAT and at least one other on the path is " +
			"indeterminate or unobserved; verify that device is not source-NATing (double NAT risk)"
	case path.nats == 0 && (path.indets >= 1 || path.unknowns >= 1):
		rep.Risk = RiskIndeterminate
		rep.Reason = "no confirmed source-NAT device on the egress path, but the NAT posture of at least one on-path device is indeterminate or unobserved"
	case unplaced.total() > 0:
		rep.Risk = RiskIndeterminate
		rep.Reason = strconv.Itoa(unplaced.total()) + " device(s) have NAT configured but their egress-path placement is unproven " +
			"(a management route does not show whether a bridged device is inline); configured NAT is not active translation on the path"
	case off.total() > 0 && path.total()+off.total() >= 2:
		rep.Risk = RiskMultipleConfigured
		rep.Reason = strconv.Itoa(path.nats+off.nats) + " devices have source-NAT configured, but they are not on the same egress path; " +
			strconv.Itoa(off.total()) + " sit downstream of the managed gateway as LAN clients"
	default:
		rep.Risk = RiskNone
		rep.Reason = "at most one device performs source NAT; no double NAT observed"
	}
	return rep
}

// natCounts tallies source-NAT, indeterminate, and unobserved devices for
// one path bucket. Unknown devices are tracked separately: they carry no
// NAT configuration facts, so they never count toward the configured
// totals, but their presence keeps the verdict indeterminate instead of
// treating an unmeasured device as a confirmed non-NAT device.
type natCounts struct {
	nats, indets, unknowns int
}

func (c *natCounts) add(role NatRole) {
	switch role {
	case RoleNatRouter:
		c.nats++
	case RoleIndeterminate:
		c.indets++
	case RoleUnknown:
		c.unknowns++
	}
}

// total counts devices with observed (or conflicting) NAT configuration
// facts. Unknowns are excluded: they have no configuration to report.
func (c natCounts) total() int { return c.nats + c.indets }
