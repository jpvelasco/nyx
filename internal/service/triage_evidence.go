package service

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/jpvelasco/nyx/internal/probe"
	"github.com/jpvelasco/nyx/internal/providers"
)

// Evidence step statuses.
const (
	evidenceOK          = "ok"
	evidenceUnavailable = "unavailable"
	evidenceError       = "error"

	evidenceLocal     = "local"
	maxEvidenceOutput = 1 << 20
)

const evidenceLimits = "Read-only fixed commands only: ip addr/route/neigh, ss -ltn, nft list ruleset (or iptables -S), docker network ls/inspect. No sudo or privilege escalation, no container inspection, no application config or credential reads, no change to Docker, routes, or firewall. Firewall lines are quoted, not evaluated."

// TriageEvidenceStep records one collection command's outcome so a partial
// collection is visible rather than silently shorter.
type TriageEvidenceStep struct {
	Name   string `json:"name"`
	Status string `json:"status"` // ok | unavailable | error
	Detail string `json:"detail,omitempty"`
}

// TriageEvidence is the opt-in host and container-network evidence from one
// explicitly selected source.
type TriageEvidence struct {
	Source           string               `json:"source"`
	Steps            []TriageEvidenceStep `json:"steps"`
	SourceOwnsTarget bool                 `json:"source_owns_target"`
	HostAddrs        []TriageHostAddr     `json:"host_addresses,omitempty"`
	Route            *triageRoute         `json:"route,omitempty"`
	Neighbor         *TriageNeighbor      `json:"neighbor,omitempty"`
	Listeners        []TriageListener     `json:"listeners,omitempty"`
	Firewall         []string             `json:"firewall_lines,omitempty"`
	Networks         []TriageNetwork      `json:"container_networks,omitempty"`
	Facts            []string             `json:"facts,omitempty"`
	Findings         []string             `json:"findings,omitempty"`
	Limits           string               `json:"limits"`
}

// evidenceSource is the one place commands may run: this host or a probe.
type evidenceSource struct {
	name  string
	local bool
	probe probe.Probe
}

// localEvidenceSupported gates the local source; the command set is Linux's.
var localEvidenceSupported = runtime.GOOS == "linux"

// resolveEvidenceSource turns an explicit selection into a runnable source.
// Nothing is guessed: an empty name never reaches here, and a probe name must
// exist in the spec file.
func resolveEvidenceSource(name, specFile string) (evidenceSource, error) {
	if name == evidenceLocal {
		if !localEvidenceSupported {
			return evidenceSource{}, errors.New("evidence_source local needs a Linux host; name a declared probe instead")
		}
		return evidenceSource{name: name, local: true}, nil
	}
	if specFile == "" {
		return evidenceSource{}, fmt.Errorf("evidence_source %q names a probe, so spec_file is required to find it (or use evidence_source local)", name)
	}
	spec, err := providers.Specs.LoadSpec(specFile)
	if err != nil {
		return evidenceSource{}, fmt.Errorf("loading spec_file for evidence_source: %w", err)
	}
	var names []string
	for _, p := range spec.Probes {
		if p.Name == name {
			return evidenceSource{name: name, probe: probe.FromSpec(p)}, nil
		}
		names = append(names, p.Name)
	}
	return evidenceSource{}, fmt.Errorf("evidence_source %q is not a probe in the spec (declared: %s)", name, strings.Join(names, ", "))
}

// runEvidenceCommand runs one allowlisted argv on the source. Callers pass
// only commands built in this package from validated values.
func (s *CheckService) runEvidenceCommand(ctx context.Context, src evidenceSource, argv []string) (string, error) {
	if s.evidenceRun != nil {
		return s.evidenceRun(ctx, src, argv)
	}
	var out string
	var err error
	if src.local {
		// #nosec G204 — argv comes from the fixed allowlist in collectEvidence, never from user input
		raw, runErr := exec.CommandContext(ctx, argv[0], argv[1:]...).CombinedOutput() // nosemgrep — argv is built only from the fixed allowlist in collectEvidence
		out, err = string(raw), runErr
	} else {
		out, err = probe.Run(ctx, src.probe, argv, false)
	}
	return out[:min(len(out), maxEvidenceOutput)], err
}

// evidenceCollector collects the steps, stopping early if the source is unreachable.
type evidenceCollector struct {
	s       *CheckService
	ctx     context.Context
	src     evidenceSource
	timeout time.Duration
	ev      *TriageEvidence
	dead    bool
}

// step runs one command and hands its output to parse. A transport failure
// marks the whole source dead; any other failure is just this step's gap.
func (r *evidenceCollector) step(name string, argv []string, parse func(out string) error) string {
	if r.dead {
		r.ev.Steps = append(r.ev.Steps, TriageEvidenceStep{Name: name, Status: evidenceError, Detail: "skipped: evidence source unreachable"})
		return evidenceError
	}
	ctx, cancel := context.WithTimeout(r.ctx, r.timeout)
	defer cancel()
	out, err := r.s.runEvidenceCommand(ctx, r.src, argv)
	st := TriageEvidenceStep{Name: name, Status: evidenceOK}
	switch {
	case err != nil && !r.src.local && probe.IsUnreachable(err):
		r.dead = true
		st.Status, st.Detail = evidenceError, err.Error()
	case err != nil:
		st.Status, st.Detail = evidenceUnavailable, firstLine(out, err)
	default:
		if perr := parse(out); perr != nil {
			st.Status, st.Detail = evidenceError, perr.Error()
		}
	}
	r.ev.Steps = append(r.ev.Steps, st)
	return st.Status
}

func firstLine(out string, err error) string {
	line := strings.TrimSpace(strings.SplitN(strings.TrimSpace(out), "\n", 2)[0])
	if line == "" {
		line = err.Error()
	}
	return line[:min(len(line), maxLineLen)]
}

// collectEvidence runs the fixed read-only command set against the source.
func (s *CheckService) collectEvidence(ctx context.Context, src evidenceSource, addr netip.Addr, port int, timeout time.Duration) *TriageEvidence {
	ev := &TriageEvidence{Source: src.name, Limits: evidenceLimits}
	r := &evidenceCollector{s: s, ctx: ctx, src: src, timeout: timeout, ev: ev}
	target := addr.String()

	r.step("host_addresses", []string{"ip", "-j", "addr", "show"}, func(out string) (err error) {
		ev.HostAddrs, err = parseHostAddrs(out)
		return err
	})
	r.step("route_to_target", []string{"ip", "-j", "route", "get", target}, func(out string) (err error) {
		ev.Route, err = parseRouteGet(out)
		return err
	})
	r.step("neighbor", []string{"ip", "-j", "neigh", "show", "to", target}, func(out string) (err error) {
		ev.Neighbor, err = parseNeighbor(out)
		return err
	})
	r.step("listeners", []string{"ss", "-ltnH"}, func(out string) error {
		ev.Listeners = parseListeners(out, port)
		return nil
	})
	r.firewall(addr, port)
	r.docker()

	analyzeEvidence(ev, addr, port)
	return ev
}

// firewall quotes matching nftables lines, falling back to iptables. Without
// privileges both fail and the step says so; nothing is escalated.
func (r *evidenceCollector) firewall(addr netip.Addr, port int) {
	collect := func(out string) error {
		r.ev.Firewall = firewallLines(out, addr, port)
		return nil
	}
	if r.step("firewall_nft", []string{"nft", "list", "ruleset"}, collect) == evidenceUnavailable {
		r.step("firewall_iptables", []string{"iptables", "-S"}, collect)
	}
}

// docker lists networks then inspects only IDs that passed the hex check.
func (r *evidenceCollector) docker() {
	var ids []string
	r.step("container_network_list", []string{"docker", "network", "ls", "--quiet", "--no-trunc"}, func(out string) error {
		ids = parseDockerIDs(out)
		return nil
	})
	if len(ids) == 0 {
		return
	}
	argv := append([]string{"docker", "network", "inspect"}, ids...)
	r.step("container_network_inspect", argv, func(out string) (err error) {
		r.ev.Networks, err = parseDockerNetworks(out)
		return err
	})
}

// analyzeEvidence derives facts and findings, drawing a conclusion only when
// the cited evidence supports it.
func analyzeEvidence(ev *TriageEvidence, addr netip.Addr, port int) {
	owners := targetOwners(addr, ev.HostAddrs, ev.Networks)
	ev.SourceOwnsTarget = len(owners) > 0 || (ev.Route != nil && ev.Route.Type == "local")
	ev.Facts = append(ev.Facts, networkFacts(ev.Networks)...)
	for _, o := range owners {
		ev.Facts = append(ev.Facts, fmt.Sprintf("%s is held by %s", addr, o.desc))
	}
	ev.Findings = append(ev.Findings, overlapFindings(ev.Networks)...)
	ev.Findings = append(ev.Findings, ownershipFindings(addr, owners)...)

	switch {
	case ev.SourceOwnsTarget && stepOK(ev, "listeners"):
		ev.Findings = append(ev.Findings, listenerFindings(addr, port, ev.Listeners)...)
	case !ev.SourceOwnsTarget:
		ev.Facts = append(ev.Facts, fmt.Sprintf("the source does not hold %s, so its listeners and firewall describe that machine, not the target", addr))
		if n := ev.Neighbor; n != nil && (strings.Contains(n.State, "FAILED") || strings.Contains(n.State, "INCOMPLETE")) {
			ev.Findings = append(ev.Findings, fmt.Sprintf("the source's neighbor entry for %s on %s is %s: no layer-2 answer from the source's vantage", addr, n.Interface, n.State))
		}
	}
}

func stepOK(ev *TriageEvidence, name string) bool {
	for _, st := range ev.Steps {
		if st.Name == name {
			return st.Status == evidenceOK
		}
	}
	return false
}
