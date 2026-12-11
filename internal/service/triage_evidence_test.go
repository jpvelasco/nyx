package service

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jpvelasco/nyx/internal/backends"
	"github.com/jpvelasco/nyx/internal/backends/system"
)

// Role-based synthetic fixtures: the service host holds 198.51.100.10 on lan0.
const (
	fxAddrs = `[{"ifname":"lo","addr_info":[{"local":"127.0.0.1"}]},
		{"ifname":"lan0","addr_info":[{"local":"198.51.100.10"},{"local":"fd00::10"}]},
		{"ifname":"br-aaaaaaaaaaaa","addr_info":[{"local":"172.20.0.1"}]}]`
	fxRouteLocal  = `[{"dst":"198.51.100.10","dev":"lan0","type":"local","prefsrc":"198.51.100.10"}]`
	fxRouteRemote = `[{"dst":"198.51.100.77","dev":"lan0","gateway":"198.51.100.1","prefsrc":"198.51.100.10"}]`
	fxNeighFailed = `[{"dst":"198.51.100.77","dev":"lan0","state":["FAILED"]}]`
	fxSS          = "LISTEN 0 4096 127.0.0.1:8080 0.0.0.0:*\nLISTEN 0 4096 [::]:22 [::]:*\nLISTEN 0 4096 *:9090 *:*\n"
	fxNFT         = "table inet filter {\n chain input {\n  type filter hook input priority 0; policy drop;\n  tcp dport 8080 accept\n  tcp dport 22 accept\n }\n}\n"
	fxDockerIDs   = "aaaaaaaaaaaa0000000000000000000000000000000000000000000000000000\nbbbbbbbbbbbb0000000000000000000000000000000000000000000000000000\n"
	fxDockerNets  = `[
	 {"Name":"app","Id":"aaaaaaaaaaaa0000","Driver":"bridge","Options":{},"IPAM":{"Config":[{"Subnet":"172.20.0.0/16","Gateway":"172.20.0.1"}]},
	  "Containers":{"c1":{"Name":"web","IPv4Address":"172.20.0.2/16","IPv6Address":""}}},
	 {"Name":"lanvlan","Id":"bbbbbbbbbbbb0000","Driver":"macvlan","Options":{"parent":"lan0"},"IPAM":{"Config":[{"Subnet":"198.51.100.0/24"}]},
	  "Containers":{"c2":{"Name":"api","IPv4Address":"198.51.100.10/24","IPv6Address":""}}}]`
)

func TestParseEvidenceOutputs(t *testing.T) {
	addrs, err := parseHostAddrs(fxAddrs)
	if err != nil || len(addrs) != 4 || addrs[1] != (TriageHostAddr{Interface: "lan0", Address: "198.51.100.10"}) {
		t.Fatalf("addrs = %+v, err %v", addrs, err)
	}
	if _, err := parseHostAddrs("not json"); err == nil {
		t.Error("garbage ip addr output must error")
	}

	route, err := parseRouteGet(fxRouteLocal)
	if err != nil || route.Type != "local" || route.Device != "lan0" {
		t.Fatalf("route = %+v, err %v", route, err)
	}
	if _, err := parseRouteGet("[]"); err == nil {
		t.Error("empty route output must error")
	}

	n, err := parseNeighbor(fxNeighFailed)
	if err != nil || n == nil || n.State != "FAILED" {
		t.Fatalf("neighbor = %+v, err %v", n, err)
	}
	if n, err := parseNeighbor("[]"); err != nil || n != nil {
		t.Errorf("no neighbor entry = %+v, %v; want nil", n, err)
	}
	if _, err := parseNeighbor("x"); err == nil {
		t.Error("garbage neighbor output must error")
	}

	if ls := parseListeners(fxSS, 8080); len(ls) != 1 || ls[0].Address != "127.0.0.1" {
		t.Errorf("listeners 8080 = %+v", ls)
	}
	if ls := parseListeners(fxSS, 9090); len(ls) != 1 || ls[0].Address != "0.0.0.0" {
		t.Errorf("wildcard listener = %+v", ls)
	}
	if ls := parseListeners("LISTEN 0 1 [fe80::1%eth0]:80 *:*\nshort\n", 80); len(ls) != 1 || ls[0].Address != "fe80::1" {
		t.Errorf("scoped listener = %+v", ls)
	}
	if ls := parseListeners(fxSS, 1234); len(ls) != 0 {
		t.Errorf("unrelated port = %+v", ls)
	}
}

func TestFirewallLinesQuotesRelevantRulesOnly(t *testing.T) {
	lines := firewallLines(fxNFT, netip.MustParseAddr("198.51.100.10"), 8080)
	if len(lines) != 2 || !strings.Contains(lines[0], "policy drop") || !strings.Contains(lines[1], "dport 8080") {
		t.Errorf("lines = %q", lines)
	}
	long := strings.Repeat("x", 400) + " dport 8080"
	if got := firewallLines(long, netip.MustParseAddr("198.51.100.10"), 8080); len(got) != 1 || len(got[0]) > maxLineLen+4 {
		t.Errorf("long line not truncated: %d", len(got[0]))
	}
	many := strings.Repeat("-A INPUT -p tcp --dport 8080 -j ACCEPT\n", 50)
	if got := firewallLines(many, netip.MustParseAddr("198.51.100.10"), 8080); len(got) != maxFirewallLines {
		t.Errorf("cap = %d, want %d", len(got), maxFirewallLines)
	}
	if got := firewallLines("-P FORWARD DROP\n-P INPUT ACCEPT\n", netip.MustParseAddr("198.51.100.10"), 80); len(got) != 1 {
		t.Errorf("iptables default drop = %q", got)
	}
}

func TestParseDockerOutputs(t *testing.T) {
	ids := parseDockerIDs(fxDockerIDs + "not-hex;rm -rf /\n$(whoami)\nAAAA\n")
	if len(ids) != 2 {
		t.Fatalf("ids = %q, want only the two valid hex IDs", ids)
	}
	var many strings.Builder
	for range maxNetworks + 5 {
		many.WriteString("aaaaaaaaaaaa\n")
	}
	if got := parseDockerIDs(many.String()); len(got) != maxNetworks {
		t.Errorf("network cap = %d", len(got))
	}

	nets, err := parseDockerNetworks(fxDockerNets)
	if err != nil || len(nets) != 2 {
		t.Fatalf("nets = %+v, err %v", nets, err)
	}
	if nets[0].ID != "aaaaaaaaaaaa" || nets[1].Parent != "lan0" || nets[0].Endpoints[0].Address != "172.20.0.2" {
		t.Errorf("parsed networks = %+v", nets)
	}
	if _, err := parseDockerNetworks("nope"); err == nil {
		t.Error("garbage docker output must error")
	}
}

func network(name, id, driver, parent string, subnets ...string) TriageNetwork {
	return TriageNetwork{Name: name, ID: id, Driver: driver, Parent: parent, Subnets: subnets}
}

func TestOverlapFindingsCiteDrivers(t *testing.T) {
	cases := []struct {
		name string
		nets []TriageNetwork
		want int
	}{
		{"two bridges overlap", []TriageNetwork{network("a", "1", "bridge", "", "172.20.0.0/16"), network("b", "2", "bridge", "", "172.20.1.0/24")}, 1},
		{"bridge and macvlan overlap", []TriageNetwork{network("a", "1", "bridge", "", "198.51.100.0/24"), network("lan", "2", "macvlan", "lan0", "198.51.100.0/24")}, 1},
		{"two macvlans sharing a segment are intended", []TriageNetwork{network("m1", "1", "macvlan", "lan0", "198.51.100.0/24"), network("m2", "2", "macvlan", "lan0", "198.51.100.0/24")}, 0},
		{"ipvlan and macvlan are intended", []TriageNetwork{network("m1", "1", "ipvlan", "lan0", "198.51.100.0/24"), network("m2", "2", "macvlan", "lan0", "198.51.100.0/24")}, 0},
		{"disjoint", []TriageNetwork{network("a", "1", "bridge", "", "172.20.0.0/16"), network("b", "2", "bridge", "", "172.21.0.0/16")}, 0},
		{"unparsable subnet ignored", []TriageNetwork{network("a", "1", "bridge", "", "bogus"), network("b", "2", "bridge", "", "172.21.0.0/16")}, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := overlapFindings(tc.nets)
			if len(got) != tc.want {
				t.Fatalf("findings = %q, want %d", got, tc.want)
			}
			if tc.want == 1 && !strings.Contains(got[0], "bridge") {
				t.Errorf("finding must cite the driver: %q", got[0])
			}
		})
	}
	facts := networkFacts([]TriageNetwork{network("lan", "2", "macvlan", "lan0", "198.51.100.0/24"), network("a", "1", "bridge", "", "172.20.0.0/16")})
	if len(facts) != 1 || !strings.Contains(facts[0], "not a conflict") {
		t.Errorf("macvlan must be reported as a fact only: %q", facts)
	}
}

func TestOwnershipFindingsNeedSharedL2Scope(t *testing.T) {
	addr := netip.MustParseAddr("198.51.100.10")
	host := []TriageHostAddr{{Interface: "lan0", Address: "198.51.100.10"}}
	macvlanClaim := network("lanvlan", "bbb", "macvlan", "lan0", "198.51.100.0/24")
	macvlanClaim.Endpoints = []TriageEndpoint{{Container: "api", Address: "198.51.100.10"}}
	bridgeClaim := network("app", "aaa", "bridge", "", "172.20.0.0/16")
	bridgeClaim.Endpoints = []TriageEndpoint{{Container: "web", Address: "198.51.100.10"}}

	got := ownershipFindings(addr, targetOwners(addr, host, []TriageNetwork{macvlanClaim}))
	if len(got) != 1 || !strings.Contains(got[0], "parent:lan0") {
		t.Fatalf("host + macvlan on the same parent must be reported with its scope: %q", got)
	}
	if got := ownershipFindings(addr, targetOwners(addr, host, []TriageNetwork{bridgeClaim})); len(got) != 0 {
		t.Errorf("a bridge network is a different L2 scope, so no duplicate: %q", got)
	}
	second := bridgeClaim
	second.Name, second.ID = "other", "ccc"
	if got := ownershipFindings(addr, targetOwners(addr, nil, []TriageNetwork{bridgeClaim, second})); len(got) != 0 {
		t.Errorf("same address on two separate bridges is not a duplicate: %q", got)
	}
	twice := bridgeClaim
	twice.Endpoints = append(twice.Endpoints, TriageEndpoint{Container: "web2", Address: "198.51.100.10"})
	if got := ownershipFindings(addr, targetOwners(addr, nil, []TriageNetwork{twice})); len(got) != 1 {
		t.Errorf("two endpoints on one network must be a duplicate: %q", got)
	}

	// A bridge gateway on the host is not a duplicate of the containers.
	gw := netip.MustParseAddr("172.20.0.1")
	hostBridge := []TriageHostAddr{{Interface: "br-aaa", Address: "172.20.0.1"}}
	app := network("app", "aaa", "bridge", "", "172.20.0.0/16")
	app.Endpoints = []TriageEndpoint{{Container: "web", Address: "172.20.0.2"}}
	if got := ownershipFindings(gw, targetOwners(gw, hostBridge, []TriageNetwork{app})); len(got) != 0 {
		t.Errorf("gateway is not a duplicate: %q", got)
	}
	if devs := []string{(TriageNetwork{Driver: "bridge", Name: "bridge"}).bridgeDevice(), (TriageNetwork{Driver: "bridge", Bridge: "docker1"}).bridgeDevice(), (TriageNetwork{Driver: "macvlan"}).bridgeDevice()}; !slices.Equal(devs, []string{"docker0", "docker1", ""}) {
		t.Errorf("bridge devices = %q", devs)
	}
}

func TestListenerFindings(t *testing.T) {
	addr := netip.MustParseAddr("198.51.100.10")
	if got := listenerFindings(addr, 8080, nil); len(got) != 1 || !strings.Contains(got[0], "nothing is listening") {
		t.Errorf("none = %q", got)
	}
	if got := listenerFindings(addr, 8080, []TriageListener{{Address: "127.0.0.1", Port: 8080}}); len(got) != 1 || !strings.Contains(got[0], "127.0.0.1") {
		t.Errorf("loopback only = %q", got)
	}
	if got := listenerFindings(addr, 8080, []TriageListener{{Address: "0.0.0.0", Port: 8080}}); len(got) != 0 {
		t.Errorf("wildcard covers target = %q", got)
	}
	if got := listenerFindings(addr, 8080, []TriageListener{{Address: "198.51.100.10", Port: 8080}}); len(got) != 0 {
		t.Errorf("exact bind covers target = %q", got)
	}
}

// fakeSource maps a joined argv to its output; a missing key behaves like a
// command that does not exist on the source.
func fakeSource(outputs map[string]string, calls *[]string) func(context.Context, evidenceSource, []string) (string, error) {
	return func(_ context.Context, _ evidenceSource, argv []string) (string, error) {
		key := strings.Join(argv, " ")
		*calls = append(*calls, key)
		if out, ok := outputs[key]; ok {
			return out, nil
		}
		return "sh: command not found", errors.New("exit status 127")
	}
}

func evidenceSvc(outputs map[string]string, calls *[]string) *CheckService {
	return &CheckService{Backend: &backends.MockBackend{
		PingResult:       &system.PingResult{Reachable: true},
		RouteResult:      &system.Route{Device: "eth0"},
		InterfacesResult: []system.Interface{{Name: "eth0", Addrs: []string{"198.51.100.5/24"}}},
	}, evidenceRun: fakeSource(outputs, calls)}
}

func TestTriageEvidenceIsOffByDefault(t *testing.T) {
	var calls []string
	svc := evidenceSvc(nil, &calls)
	rep, err := svc.TriageService(context.Background(), ServiceTriageRequest{Host: "127.0.0.1", Port: 1, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Evidence != nil || len(calls) != 0 {
		t.Errorf("evidence collected without an explicit source: %+v, calls %q", rep.Evidence, calls)
	}
}

func TestTriageEvidenceOwnerWithLoopbackOnlyListener(t *testing.T) {
	var calls []string
	svc := evidenceSvc(map[string]string{
		"ip -j addr show":                      fxAddrs,
		"ip -j route get 198.51.100.10":        fxRouteLocal,
		"ip -j neigh show to 198.51.100.10":    "[]",
		"ss -ltnH":                             fxSS,
		"nft list ruleset":                     fxNFT,
		"docker network ls --quiet --no-trunc": fxDockerIDs,
		"docker network inspect " + strings.Join(strings.Fields(strings.ReplaceAll(fxDockerIDs, "\n", " ")), " "): fxDockerNets,
	}, &calls)
	withLocalSource(t, true)
	rep, err := svc.TriageService(context.Background(), ServiceTriageRequest{Host: "198.51.100.10", Port: 8080, Timeout: time.Second, EvidenceSource: "local"})
	if err != nil {
		t.Fatal(err)
	}
	ev := rep.Evidence
	if ev == nil || !ev.SourceOwnsTarget || ev.Source != "local" {
		t.Fatalf("evidence = %+v", ev)
	}
	for _, st := range ev.Steps {
		if st.Status != evidenceOK {
			t.Errorf("step %s = %s (%s)", st.Name, st.Status, st.Detail)
		}
	}
	joined := strings.Join(ev.Findings, "\n")
	if !strings.Contains(joined, "listening only on 127.0.0.1") || !strings.Contains(joined, "parent:lan0") {
		t.Errorf("findings must show the loopback-only listener and the macvlan duplicate with its scope:\n%s", joined)
	}
	if len(ev.Firewall) == 0 || len(ev.Networks) != 2 || len(ev.Facts) == 0 {
		t.Errorf("firewall %q networks %d facts %q", ev.Firewall, len(ev.Networks), ev.Facts)
	}
	for _, c := range calls {
		if strings.Contains(c, "sudo") || strings.Contains(c, "docker inspect") || strings.Contains(c, "docker exec") {
			t.Errorf("command outside the read-only allowlist: %q", c)
		}
	}
}

func TestTriageEvidenceRemoteSourceAndGaps(t *testing.T) {
	var calls []string
	svc := evidenceSvc(map[string]string{
		"ip -j addr show":                   fxAddrs,
		"ip -j route get 198.51.100.77":     fxRouteRemote,
		"ip -j neigh show to 198.51.100.77": fxNeighFailed,
		"ss -ltnH":                          fxSS,
		"iptables -S":                       "-P FORWARD DROP\n",
	}, &calls)
	withLocalSource(t, true)
	rep, err := svc.TriageService(context.Background(), ServiceTriageRequest{Host: "198.51.100.77", Port: 8080, Timeout: time.Second, EvidenceSource: "local"})
	if err != nil {
		t.Fatal(err)
	}
	ev := rep.Evidence
	if ev.SourceOwnsTarget {
		t.Fatal("source must not claim a target it does not hold")
	}
	joined := strings.Join(ev.Findings, "\n")
	if !strings.Contains(joined, "FAILED") || strings.Contains(joined, "listening") {
		t.Errorf("a non-owning source reports the neighbor state, never listener conclusions:\n%s", joined)
	}
	status := map[string]string{}
	for _, st := range ev.Steps {
		status[st.Name] = st.Status
	}
	if status["firewall_nft"] != evidenceUnavailable || status["firewall_iptables"] != evidenceOK || status["container_network_list"] != evidenceUnavailable {
		t.Errorf("steps = %v", status)
	}
	if slices.Contains(calls, "docker network inspect") {
		t.Error("inspect must not run without network IDs")
	}
}

func TestTriageEvidenceStepErrorsAreReported(t *testing.T) {
	var calls []string
	svc := evidenceSvc(map[string]string{
		"ip -j addr show": "garbage", "ip -j route get 198.51.100.10": "garbage", "ip -j neigh show to 198.51.100.10": "garbage",
		"ss -ltnH": "", "nft list ruleset": "", "docker network ls --quiet --no-trunc": fxDockerIDs,
		"docker network inspect " + strings.Join(strings.Fields(strings.ReplaceAll(fxDockerIDs, "\n", " ")), " "): "garbage",
	}, &calls)
	withLocalSource(t, true)
	rep, err := svc.TriageService(context.Background(), ServiceTriageRequest{Host: "198.51.100.10", Port: 8080, Timeout: time.Second, EvidenceSource: "local"})
	if err != nil {
		t.Fatal(err)
	}
	errs := 0
	for _, st := range rep.Evidence.Steps {
		if st.Status == evidenceError {
			errs++
		}
	}
	if errs != 4 || rep.Evidence.SourceOwnsTarget {
		t.Errorf("error steps = %d, owns = %v; unreadable output must not produce conclusions", errs, rep.Evidence.SourceOwnsTarget)
	}
}

func withLocalSource(t *testing.T, supported bool) {
	t.Helper()
	old := localEvidenceSupported
	localEvidenceSupported = supported
	t.Cleanup(func() { localEvidenceSupported = old })
}

func TestResolveEvidenceSource(t *testing.T) {
	withLocalSource(t, false)
	if _, err := resolveEvidenceSource("local", ""); err == nil || !strings.Contains(err.Error(), "Linux") {
		t.Errorf("local on a non-Linux host: %v", err)
	}
	withLocalSource(t, true)
	if src, err := resolveEvidenceSource("local", ""); err != nil || !src.local {
		t.Errorf("local: %+v, %v", src, err)
	}
	if _, err := resolveEvidenceSource("p1", ""); err == nil || !strings.Contains(err.Error(), "spec_file") {
		t.Errorf("probe without spec_file: %v", err)
	}
	if _, err := resolveEvidenceSource("p1", filepath.Join(t.TempDir(), "missing.yaml")); err == nil {
		t.Error("missing spec must error")
	}
	path := filepath.Join(t.TempDir(), "spec.yaml")
	spec := "version: 1\nsite: test\nprobes:\n  - name: lab\n    host: 192.0.2.1\n    user: admin\n"
	if err := os.WriteFile(path, []byte(spec), 0o600); err != nil {
		t.Fatal(err)
	}
	src, err := resolveEvidenceSource("lab", path)
	if err != nil || src.local || src.probe.Host != "192.0.2.1" {
		t.Errorf("probe source = %+v, %v", src, err)
	}
	if _, err := resolveEvidenceSource("nope", path); err == nil || !strings.Contains(err.Error(), "lab") {
		t.Errorf("unknown probe must list the declared ones: %v", err)
	}
	var calls []string
	svc := evidenceSvc(nil, &calls)
	if _, err := svc.TriageService(context.Background(), ServiceTriageRequest{Host: "198.51.100.10", Port: 80, EvidenceSource: "nope", SpecFile: path}); err == nil || len(calls) != 0 {
		t.Errorf("a bad evidence source must fail before any command runs: %v, calls %q", err, calls)
	}
}

func TestFirstLineFallsBackToError(t *testing.T) {
	if got := firstLine("", errors.New("boom")); got != "boom" {
		t.Errorf("got %q", got)
	}
	if got := firstLine("permission denied\nmore", errors.New("x")); got != "permission denied" {
		t.Errorf("got %q", got)
	}
}
