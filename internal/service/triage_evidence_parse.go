package service

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// Parsers for the fixed read-only commands used by host evidence collection.
// Each takes raw command output and returns only the fields the analysis
// needs; nothing here runs a command.

const (
	maxFirewallLines = 20
	maxLineLen       = 200
	maxNetworks      = 32
)

var dockerIDPattern = regexp.MustCompile(`^[0-9a-f]{12,64}$`)

// TriageHostAddr is one address assigned to a host interface.
type TriageHostAddr struct {
	Interface string `json:"interface"`
	Address   string `json:"address"`
}

// TriageListener is one TCP listener on the evidence source.
type TriageListener struct {
	Address string `json:"address"`
	Port    int    `json:"port"`
}

// TriageEndpoint is one container endpoint on a network.
type TriageEndpoint struct {
	Container string `json:"container"`
	Address   string `json:"address"`
}

// TriageNetwork is one container network's driver, IPAM, and endpoint data.
type TriageNetwork struct {
	Name      string           `json:"name"`
	ID        string           `json:"id"`
	Driver    string           `json:"driver"`
	Parent    string           `json:"parent,omitempty"`
	Bridge    string           `json:"bridge,omitempty"`
	Subnets   []string         `json:"subnets,omitempty"`
	Gateways  []string         `json:"gateways,omitempty"`
	Endpoints []TriageEndpoint `json:"endpoints,omitempty"`
}

func parseHostAddrs(out string) ([]TriageHostAddr, error) {
	var raw []struct {
		Ifname   string `json:"ifname"`
		AddrInfo []struct {
			Local string `json:"local"`
		} `json:"addr_info"`
	}
	if err := json.Unmarshal([]byte(out), &raw); err != nil {
		return nil, fmt.Errorf("unreadable `ip -j addr` output: %w", err)
	}
	var addrs []TriageHostAddr
	for _, r := range raw {
		for _, a := range r.AddrInfo {
			if ip, err := netip.ParseAddr(a.Local); err == nil {
				addrs = append(addrs, TriageHostAddr{Interface: r.Ifname, Address: ip.Unmap().String()})
			}
		}
	}
	return addrs, nil
}

// triageRoute is the kernel's route decision for the target.
type triageRoute struct {
	Type    string `json:"type,omitempty"`
	Device  string `json:"device,omitempty"`
	Gateway string `json:"gateway,omitempty"`
	Source  string `json:"source,omitempty"`
}

func parseRouteGet(out string) (*triageRoute, error) {
	var raw []struct {
		Type    string `json:"type"`
		Dev     string `json:"dev"`
		Gateway string `json:"gateway"`
		Prefsrc string `json:"prefsrc"`
	}
	if err := json.Unmarshal([]byte(out), &raw); err != nil || len(raw) == 0 {
		return nil, fmt.Errorf("unreadable `ip -j route get` output")
	}
	r := raw[0]
	return &triageRoute{Type: r.Type, Device: r.Dev, Gateway: r.Gateway, Source: r.Prefsrc}, nil
}

// TriageNeighbor is the source's neighbor-table entry for the target.
type TriageNeighbor struct {
	Interface string `json:"interface"`
	State     string `json:"state"`
}

func parseNeighbor(out string) (*TriageNeighbor, error) {
	var raw []struct {
		Dev   string   `json:"dev"`
		State []string `json:"state"`
	}
	if err := json.Unmarshal([]byte(out), &raw); err != nil {
		return nil, fmt.Errorf("unreadable `ip -j neigh` output: %w", err)
	}
	if len(raw) == 0 {
		return nil, nil
	}
	return &TriageNeighbor{Interface: raw[0].Dev, State: strings.Join(raw[0].State, ",")}, nil
}

// parseListeners returns the listeners on port from `ss -ltnH` output.
func parseListeners(out string, port int) []TriageListener {
	var ls []TriageListener
	for line := range strings.SplitSeq(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		ap, err := netip.ParseAddrPort(strings.Replace(fields[3], "*:", "0.0.0.0:", 1))
		if err != nil || int(ap.Port()) != port {
			continue
		}
		ls = append(ls, TriageListener{Address: ap.Addr().WithZone("").Unmap().String(), Port: port})
	}
	return ls
}

// firewallLines returns the ruleset lines that mention the port or target,
// plus default-drop policies, capped. The ruleset is never evaluated.
func firewallLines(out string, addr netip.Addr, port int) []string {
	portTok := strconv.Itoa(port)
	var lines []string
	for line := range strings.SplitSeq(out, "\n") {
		l := strings.TrimSpace(line)
		lower := strings.ToLower(l)
		match := strings.Contains(l, addr.String()) || hasPortToken(l, portTok) ||
			(strings.Contains(lower, "policy drop") || strings.HasPrefix(l, "-P ") && strings.HasSuffix(lower, " drop"))
		if !match {
			continue
		}
		if len(l) > maxLineLen {
			l = l[:maxLineLen] + "…"
		}
		lines = append(lines, l)
		if len(lines) == maxFirewallLines {
			break
		}
	}
	return lines
}

func hasPortToken(line, port string) bool {
	for _, f := range strings.FieldsFunc(line, func(r rune) bool { return r == ' ' || r == ',' || r == '{' || r == '}' || r == ':' || r == '=' }) {
		if f == port {
			return true
		}
	}
	return false
}

// parseDockerIDs validates the network IDs from `docker network ls`; an ID
// that is not plain hex is dropped so it can never reach another command.
func parseDockerIDs(out string) []string {
	var ids []string
	for line := range strings.SplitSeq(out, "\n") {
		if id := strings.TrimSpace(line); dockerIDPattern.MatchString(id) {
			ids = append(ids, id)
		}
		if len(ids) == maxNetworks {
			break
		}
	}
	return ids
}

func parseDockerNetworks(out string) ([]TriageNetwork, error) {
	var raw []struct {
		Name    string            `json:"Name"`
		ID      string            `json:"Id"`
		Driver  string            `json:"Driver"`
		Options map[string]string `json:"Options"`
		IPAM    struct {
			Config []struct {
				Subnet  string `json:"Subnet"`
				Gateway string `json:"Gateway"`
			} `json:"Config"`
		} `json:"IPAM"`
		Containers map[string]struct {
			Name        string `json:"Name"`
			IPv4Address string `json:"IPv4Address"`
			IPv6Address string `json:"IPv6Address"`
		} `json:"Containers"`
	}
	if err := json.Unmarshal([]byte(out), &raw); err != nil {
		return nil, fmt.Errorf("unreadable `docker network inspect` output: %w", err)
	}
	nets := make([]TriageNetwork, 0, len(raw))
	for _, r := range raw {
		n := TriageNetwork{Name: r.Name, ID: shortID(r.ID), Driver: r.Driver, Parent: r.Options["parent"], Bridge: r.Options["com.docker.network.bridge.name"]}
		for _, c := range r.IPAM.Config {
			if c.Subnet != "" {
				n.Subnets = append(n.Subnets, c.Subnet)
			}
			if c.Gateway != "" {
				n.Gateways = append(n.Gateways, c.Gateway)
			}
		}
		for _, c := range r.Containers {
			for _, a := range []string{c.IPv4Address, c.IPv6Address} {
				if p, err := netip.ParsePrefix(a); err == nil {
					n.Endpoints = append(n.Endpoints, TriageEndpoint{Container: c.Name, Address: p.Addr().Unmap().String()})
				}
			}
		}
		nets = append(nets, n)
	}
	return nets, nil
}

func shortID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}
