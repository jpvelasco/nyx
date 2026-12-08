package service

import (
	"context"
	"fmt"
	"net"
	"strings"

	topology "github.com/jpvelasco/nyx/internal/topology"
)

// TopologyOptions selects which providers to observe. Both can be set
// (the common case: Omada gateway upstream of an in-line OPNsense box) or
// either one alone. The credentials come from the per-provider options —
// this struct only says what to ask each one for.
type TopologyOptions struct {
	Omada       *OmadaOptions    // nil = do not observe Omada
	Opnsense    *OpnsenseOptions // nil = do not observe OPNsense
	Fingerprint bool
	// Detail attaches private segment addressing and probe candidates to
	// the fingerprint. It implies Fingerprint.
	Detail bool
	// Matrix attaches the segment-pair enforcement matrix to the
	// fingerprint. It implies Fingerprint.
	Matrix bool
}

// fingerprintScope says how much the fingerprint reads.
type fingerprintScope int

const (
	noFingerprint fingerprintScope = iota
	fingerprintRoles
	fingerprintDetail
)

func (o TopologyOptions) fingerprintScope() fingerprintScope {
	switch {
	case o.Detail:
		return fingerprintDetail
	case o.Fingerprint, o.Matrix:
		return fingerprintRoles
	}
	return noFingerprint
}

// TopologyReport is the agent-facing topology assessment: per-provider NAT
// posture plus the combined double-NAT risk. The NAT summaries are the
// evidence; the risk verdict is derived from them.
type TopologyReport struct {
	Omada       *OmadaNatFacts          `json:"omada,omitempty"`
	Opnsense    *OpnsenseNatSummary     `json:"opnsense,omitempty"`
	Devices     []topology.DeviceReport `json:"devices"`
	Risk        string                  `json:"risk"`
	Reason      string                  `json:"reason"`
	Fingerprint *topology.Fingerprint   `json:"fingerprint,omitempty"`
}

// TopologyService composes the Omada and OPNsense observation surfaces into
// a topology assessment. It is read-only: it issues only GETs.
type TopologyService struct {
	Omada    *OmadaService
	Opnsense *OpnsenseService
}

// NewTopologyService creates a TopologyService over the real observation
// services.
func NewTopologyService() *TopologyService {
	return &TopologyService{
		Omada:    NewOmadaService(),
		Opnsense: NewOpnsenseService(),
	}
}

// Report gathers the NAT posture from each configured provider and derives
// the double-NAT risk. At least one provider must be configured; a fetch
// failure from either is a hard error — a partial picture would produce a
// confidently wrong verdict.
func (s *TopologyService) Report(ctx context.Context, opts TopologyOptions) (*TopologyReport, error) {
	if opts.Omada == nil && opts.Opnsense == nil {
		return nil, fmt.Errorf("topology report needs at least one provider configured (omada and/or opnsense)")
	}

	rep := &TopologyReport{Devices: []topology.DeviceReport{}}
	var facts []topology.DeviceFacts
	var omadaFacts *OmadaNatFacts
	var opnsenseInterfaces []OpnsenseInterface

	if opts.Omada != nil {
		var err error
		omadaFacts, err = s.Omada.natFacts(ctx, *opts.Omada, opts.fingerprintScope())
		if err != nil {
			return nil, fmt.Errorf("observing omada: %w", err)
		}
		rep.Omada = omadaFacts
		facts = append(facts, topology.DeviceFacts{
			Provider:          topology.ProviderOmada,
			HasManagedGateway: omadaFacts.HasManagedGateway,
			PortForwardRules:  omadaFacts.PortForwardRules,
			OneToOneRules:     omadaFacts.OneToOneRules,
		})
	}

	if opts.Opnsense != nil {
		nat, err := s.Opnsense.GetNAT(ctx, *opts.Opnsense)
		if err != nil {
			return nil, fmt.Errorf("observing opnsense: %w", err)
		}
		rep.Opnsense = nat
		opnsenseFacts := topology.DeviceFacts{
			Provider:         topology.ProviderOpnsense,
			OutboundNatMode:  nat.OutboundNatMode,
			SourceNatRules:   len(nat.SourceNatRules),
			PortForwardRules: len(nat.PortForwardRules),
			OneToOneRules:    len(nat.OneToOneRules),
		}
		// Path membership is best-effort: a missing interfaces read
		// leaves the device on-path (conservative). A default route
		// through the managed gateway only places a device that is
		// observed routing; a bridged one stays unplaced (#427).
		// Addresses stay in this function — they never enter
		// DeviceFacts.
		opnsenseInterfaces, _ = s.Opnsense.ListInterfaces(ctx, *opts.Opnsense)
		if omadaFacts != nil && addrsOverlap(omadaFacts.gatewayIPs, interfaceGateways(opnsenseInterfaces)) {
			opnsenseFacts.DefaultRouteViaManagedGateway = true
			bridges, err := s.Opnsense.ListBridges(ctx, *opts.Opnsense)
			opnsenseFacts.RoutedForwarding = observedRouting(bridges, err)
		}
		facts = append(facts, opnsenseFacts)
	}

	classified := topology.BuildReport(facts)
	rep.Devices = classified.Devices
	rep.Risk = string(classified.Risk)
	rep.Reason = classified.Reason
	if opts.fingerprintScope() != noFingerprint {
		rep.Fingerprint = s.fingerprint(ctx, opts, rep, opnsenseInterfaces)
	}
	return rep, nil
}

// hasBridgedForwarding reports whether any bridge joins two or more
// members, so frames can be forwarded between them at layer 2.
func hasBridgedForwarding(bridges []OpnsenseBridge) bool {
	for _, b := range bridges {
		if len(b.Members) >= 2 {
			return true
		}
	}
	return false
}

// observedRouting reports whether the bridge inventory was read and shows
// no forwarding bridge. An unreadable inventory proves nothing.
func observedRouting(bridges []OpnsenseBridge, err error) bool {
	return err == nil && !hasBridgedForwarding(bridges)
}

// interfaceGateways collects the default-gateway addresses advertised on
// every interface. Empty values are dropped.
func interfaceGateways(ifaces []OpnsenseInterface) []string {
	out := make([]string, 0, len(ifaces))
	for _, i := range ifaces {
		if g := strings.TrimSpace(i.Gateway); g != "" {
			out = append(out, g)
		}
	}
	return out
}

// addrsOverlap reports whether any address in a equals any address in b.
// Comparison is IP-canonical and never emits the values.
func addrsOverlap(a, b []string) bool {
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	seen := make(map[string]struct{}, len(a))
	for _, s := range a {
		if ip := canonicalIP(s); ip != "" {
			seen[ip] = struct{}{}
		}
	}
	for _, s := range b {
		if _, ok := seen[canonicalIP(s)]; ok {
			return true
		}
	}
	return false
}

// canonicalIP returns the net.IP string form of s, or "" if s is not an IP.
func canonicalIP(s string) string {
	ip := net.ParseIP(strings.TrimSpace(s))
	if ip == nil {
		return ""
	}
	return ip.String()
}
