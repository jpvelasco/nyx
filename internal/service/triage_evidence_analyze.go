package service

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// Analysis of collected host and container-network evidence. Everything here
// is a pure function of the parsed data. A conclusion is only drawn when the
// driver or interface evidence it cites supports it; macvlan and ipvlan are
// reported as facts, never as conflicts.

// sharedL2Driver reports drivers whose networks deliberately share a parent
// interface and subnet with the host's LAN, so overlap is expected.
func sharedL2Driver(driver string) bool { return driver == "macvlan" || driver == "ipvlan" }

// domain is the layer-2 scope an endpoint lives in: the parent interface for
// macvlan/ipvlan, otherwise the network itself.
func (n TriageNetwork) domain() string {
	if sharedL2Driver(n.Driver) && n.Parent != "" {
		return "parent:" + n.Parent
	}
	return "net:" + n.ID
}

// bridgeDevice is the host interface a bridge network is attached to.
func (n TriageNetwork) bridgeDevice() string {
	switch {
	case n.Driver != "bridge":
		return ""
	case n.Bridge != "":
		return n.Bridge
	case n.Name == "bridge":
		return "docker0"
	default:
		return "br-" + n.ID
	}
}

// networkFacts states how each network is configured, without judging it.
func networkFacts(nets []TriageNetwork) []string {
	var facts []string
	for _, n := range nets {
		if !sharedL2Driver(n.Driver) {
			continue
		}
		facts = append(facts, fmt.Sprintf("network %q uses %s on parent %q with subnets %s; shared layer-2 addressing is this driver's design, not a conflict by itself",
			n.Name, n.Driver, n.Parent, strings.Join(n.Subnets, ",")))
	}
	return facts
}

// overlapFindings reports networks whose subnets overlap when at least one
// side is host-routed (not macvlan/ipvlan), citing both drivers and subnets.
func overlapFindings(nets []TriageNetwork) []string {
	var out []string
	for i, a := range nets {
		for _, b := range nets[i+1:] {
			if sharedL2Driver(a.Driver) && sharedL2Driver(b.Driver) {
				continue
			}
			if sa, sb, ok := overlappingSubnets(a, b); ok {
				out = append(out, fmt.Sprintf("networks %q (%s, subnet %s) and %q (%s, subnet %s) overlap; the host has competing routes for the shared range",
					a.Name, a.Driver, sa, b.Name, b.Driver, sb))
			}
		}
	}
	return out
}

func overlappingSubnets(a, b TriageNetwork) (string, string, bool) {
	for _, sa := range a.Subnets {
		pa, err := netip.ParsePrefix(sa)
		if err != nil {
			continue
		}
		for _, sb := range b.Subnets {
			if pb, err := netip.ParsePrefix(sb); err == nil && pa.Overlaps(pb) {
				return sa, sb, true
			}
		}
	}
	return "", "", false
}

// owner is one claimant of an address and the layer-2 scopes it lives in.
type owner struct {
	desc    string
	domains []string
}

// targetOwners lists everything on the source that holds the target address.
func targetOwners(addr netip.Addr, host []TriageHostAddr, nets []TriageNetwork) []owner {
	var owners []owner
	for _, h := range host {
		if h.Address != addr.String() {
			continue
		}
		o := owner{desc: fmt.Sprintf("host interface %s", h.Interface), domains: []string{"parent:" + h.Interface}}
		for _, n := range nets {
			if dev := n.bridgeDevice(); dev != "" && dev == h.Interface {
				o.domains = append(o.domains, n.domain())
			}
		}
		owners = append(owners, o)
	}
	for _, n := range nets {
		for _, e := range n.Endpoints {
			if e.Address == addr.String() {
				owners = append(owners, owner{
					desc:    fmt.Sprintf("container %q on %s network %q", e.Container, n.Driver, n.Name),
					domains: []string{n.domain()},
				})
			}
		}
	}
	return owners
}

// ownershipFindings reports the target address claimed twice in one layer-2
// scope, naming the shared scope as the supporting evidence.
func ownershipFindings(addr netip.Addr, owners []owner) []string {
	var out []string
	for i, a := range owners {
		for _, b := range owners[i+1:] {
			for _, d := range a.domains {
				if slices.Contains(b.domains, d) {
					out = append(out, fmt.Sprintf("%s is claimed by both %s and %s in the same layer-2 scope (%s)", addr, a.desc, b.desc, d))
					break
				}
			}
		}
	}
	return out
}

// listenerFindings explains the port state, but only for a source that owns
// the target address: listeners on any other machine say nothing about it.
func listenerFindings(addr netip.Addr, port int, ls []TriageListener) []string {
	if len(ls) == 0 {
		return []string{fmt.Sprintf("nothing is listening on TCP %d on the source that owns %s", port, addr)}
	}
	covered := false
	for _, l := range ls {
		if ip, err := netip.ParseAddr(l.Address); err == nil && (ip.IsUnspecified() || ip == addr) {
			covered = true
		}
	}
	if covered {
		return nil
	}
	var bound []string
	for _, l := range ls {
		bound = append(bound, l.Address)
	}
	return []string{fmt.Sprintf("TCP %d is listening only on %s, not on %s", port, strings.Join(bound, ","), addr)}
}
