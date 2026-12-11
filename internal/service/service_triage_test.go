package service

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jpvelasco/nyx/internal/backends"
	"github.com/jpvelasco/nyx/internal/backends/system"
)

type timeoutError struct{}

func (timeoutError) Error() string   { return "i/o timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return false }

func triageBackend(reachable bool) *backends.MockBackend {
	return &backends.MockBackend{
		PingResult:       &system.PingResult{Reachable: reachable},
		RouteResult:      &system.Route{Device: "eth0", Gateway: "192.0.2.1", Destination: "198.51.100.0/24"},
		InterfacesResult: []system.Interface{{Name: "eth0", Addrs: []string{"198.51.100.5/24"}}, {Name: "lo", Addrs: []string{"127.0.0.1/8"}}},
	}
}

func loopbackPort(t *testing.T, ts *httptest.Server) int {
	t.Helper()
	_, p, err := net.SplitHostPort(strings.TrimPrefix(strings.TrimPrefix(ts.URL, "https://"), "http://"))
	if err != nil {
		t.Fatal(err)
	}
	n, _ := strconv.Atoi(p)
	return n
}

func TestTriageServiceKeepsLayersSeparate(t *testing.T) {
	var gotPaths []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPaths = append(gotPaths, r.Method+" "+r.URL.Path)
		if r.URL.Path == "/ready" {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(ts.Close)

	svc := &CheckService{Backend: triageBackend(false)}
	rep, err := svc.TriageService(context.Background(), ServiceTriageRequest{
		Host: "127.0.0.1", Port: loopbackPort(t, ts), Scheme: "http", HealthPath: "/health", ReadinessPath: "ready", Timeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.ICMP.Status != triageUnreachable || rep.TCP.Status != triageOpen {
		t.Fatalf("icmp/tcp = %s/%s, want unreachable/open", rep.ICMP.Status, rep.TCP.Status)
	}
	if rep.Health.Status != triageResponded || rep.Health.StatusCode != 200 || rep.Readiness.StatusCode != 503 {
		t.Fatalf("health=%+v readiness=%+v", rep.Health, rep.Readiness)
	}
	if rep.Inference.Status != "not_attempted" || !strings.Contains(rep.Limits, "No scan, flood, inference request") {
		t.Fatalf("inference/limits = %+v / %q", rep.Inference, rep.Limits)
	}
	if rep.Vantage.Device != "eth0" || rep.Vantage.Gateway != "192.0.2.1" || len(rep.Vantage.SourceAddrs) != 1 {
		t.Fatalf("vantage = %+v", rep.Vantage)
	}
	if rep.ICMP.ObservedAt.IsZero() || rep.TCP.ObservedAt.IsZero() || rep.Health.ObservedAt.IsZero() {
		t.Fatal("every step must carry an observation time")
	}
	joined := strings.Join(rep.Findings, " | ")
	for _, want := range []string{"failed ping alone is not evidence of an outage", "readiness read returned status 503"} {
		if !strings.Contains(joined, want) {
			t.Errorf("findings missing %q: %s", want, joined)
		}
	}
	if strings.Join(gotPaths, ",") != "GET /health,GET /ready" {
		t.Fatalf("unexpected requests %v: exactly one GET per requested path", gotPaths)
	}
}

func TestTriageServiceDoesNotFollowRedirects(t *testing.T) {
	hits := 0
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
	}))
	t.Cleanup(ts.Close)
	rep, err := (&CheckService{Backend: triageBackend(true)}).TriageService(context.Background(), ServiceTriageRequest{Host: "127.0.0.1", Port: loopbackPort(t, ts), Scheme: "http"})
	if err != nil || rep.Health.StatusCode != http.StatusFound || hits != 1 {
		t.Fatalf("status=%d hits=%d err=%v; a redirect must be reported, not followed", rep.Health.StatusCode, hits, err)
	}
}

func TestTriageServiceTCPRefusedIsNotTimeout(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close() // nothing listens here any more

	rep, err := (&CheckService{Backend: triageBackend(true)}).TriageService(context.Background(), ServiceTriageRequest{Host: "127.0.0.1", Port: port, Scheme: "http", Timeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if rep.TCP.Status != triageRefused || rep.Health.Status != triageRefused {
		t.Fatalf("tcp=%s health=%s, want refused/refused", rep.TCP.Status, rep.Health.Status)
	}
	if !strings.Contains(strings.Join(rep.Findings, " "), "actively refused") {
		t.Fatalf("findings = %v", rep.Findings)
	}
}

func TestTriageServiceTimeoutAndErrorClassification(t *testing.T) {
	svc := &CheckService{Backend: triageBackend(true), triageDial: func(context.Context, string, string) (net.Conn, error) { return nil, timeoutError{} }}
	rep, err := svc.TriageService(context.Background(), ServiceTriageRequest{Host: "192.0.2.10", Port: 8080, Scheme: "http", Timeout: time.Second})
	if err != nil || rep.TCP.Status != triageTimeout || rep.Health.Status != triageTimeout {
		t.Fatalf("rep = %+v, err = %v", rep, err)
	}
	if !strings.Contains(strings.Join(rep.Findings, " "), "answers ICMP but this TCP port gets no response") {
		t.Fatalf("findings = %v", rep.Findings)
	}

	svc.Backend = triageBackend(false)
	rep, _ = svc.TriageService(context.Background(), ServiceTriageRequest{Host: "192.0.2.10", Port: 8080})
	if !strings.Contains(strings.Join(rep.Findings, " "), "traffic is dropped or the host is down") || rep.Health.Status != triageNotRequested {
		t.Fatalf("no-ICMP timeout findings = %v health=%s", rep.Findings, rep.Health.Status)
	}

	svc.triageDial = func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("network is unreachable")
	}
	rep, _ = svc.TriageService(context.Background(), ServiceTriageRequest{Host: "192.0.2.10", Port: 8080})
	if rep.TCP.Status != triageError || !strings.Contains(strings.Join(rep.Findings, " "), "neither a refusal nor a timeout") {
		t.Fatalf("generic error = %+v", rep.TCP)
	}
}

func TestTriageServiceReportsTLSFailureAndSchemeMismatch(t *testing.T) {
	tlsServer := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(tlsServer.Close)
	svc := &CheckService{Backend: triageBackend(true)}
	port := loopbackPort(t, tlsServer)

	rep, err := svc.TriageService(context.Background(), ServiceTriageRequest{Host: "127.0.0.1", Port: port, Scheme: "https", Timeout: 2 * time.Second})
	if err != nil || rep.TCP.Status != triageOpen || rep.Health.Status != triageTLSError {
		t.Fatalf("untrusted cert: tcp=%s health=%s err=%v", rep.TCP.Status, rep.Health.Status, err)
	}
	rep, _ = svc.TriageService(context.Background(), ServiceTriageRequest{Host: "127.0.0.1", Port: port, Scheme: "https", SkipTLSVerify: true, Timeout: 2 * time.Second})
	if rep.Health.Status != triageResponded {
		t.Fatalf("skip_tls_verify must reach the service: %+v", rep.Health)
	}
	rep, _ = svc.TriageService(context.Background(), ServiceTriageRequest{Host: "127.0.0.1", Port: port, Scheme: "http", Timeout: 2 * time.Second})
	if rep.Health.StatusCode != http.StatusBadRequest || !strings.Contains(strings.Join(rep.Findings, " "), "status 400") {
		t.Fatalf("plain HTTP to a TLS listener: %+v findings=%v", rep.Health, rep.Findings)
	}
}

func TestTriageServiceVantageWhenRouteLookupFails(t *testing.T) {
	b := triageBackend(true)
	b.RouteResult, b.RouteErr = nil, backends.BackendError("no route to host")
	svc := &CheckService{Backend: b, triageDial: func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("connection refused") }}
	rep, err := svc.TriageService(context.Background(), ServiceTriageRequest{Host: "192.0.2.10", Port: 22})
	if err != nil || rep.Vantage.RouteError == "" || rep.Vantage.Device != "" || rep.TCP.Status != triageRefused {
		t.Fatalf("rep = %+v, err = %v", rep, err)
	}
	if !strings.Contains(strings.Join(rep.Findings, " "), "vantage interface is unknown") {
		t.Fatalf("findings = %v", rep.Findings)
	}
}

func TestTriageServiceRejectsUnboundedOrAmbiguousInput(t *testing.T) {
	svc := &CheckService{Backend: triageBackend(true)}
	for name, req := range map[string]ServiceTriageRequest{
		"hostname":     {Host: "service.example", Port: 80},
		"empty":        {Port: 80},
		"port zero":    {Host: "192.0.2.10"},
		"port too big": {Host: "192.0.2.10", Port: 70000},
		"bad scheme":   {Host: "192.0.2.10", Port: 80, Scheme: "ftp"},
		"metadata v4":  {Host: "169.254.169.254", Port: 80, Scheme: "http"},
		"metadata v6":  {Host: "fd00:ec2::254", Port: 80, Scheme: "http"},
		"mapped meta":  {Host: "::ffff:169.254.169.254", Port: 80, Scheme: "http"},
		"zoned meta":   {Host: "fd00:ec2::254%eth0", Port: 80, Scheme: "http"},
		"zoned v4ish":  {Host: "fe80::1%eth0", Port: 80},
		"link-local":   {Host: "fe80::1", Port: 80},
		"multicast":    {Host: "224.0.0.1", Port: 80},
		"unspecified":  {Host: "0.0.0.0", Port: 80},
		"query path":   {Host: "192.0.2.10", Port: 80, Scheme: "http", HealthPath: "/h?x=1"},
		"fragment":     {Host: "192.0.2.10", Port: 80, Scheme: "http", ReadinessPath: "/r#frag"},
		"traversal":    {Host: "192.0.2.10", Port: 80, Scheme: "http", HealthPath: "/a/../b"},
		"encoded dots": {Host: "192.0.2.10", Port: 80, Scheme: "http", HealthPath: "/%2e%2e/x"},
		"space":        {Host: "192.0.2.10", Port: 80, Scheme: "http", HealthPath: "/a b"},
		"long path":    {Host: "192.0.2.10", Port: 80, Scheme: "http", HealthPath: "/" + strings.Repeat("a", 300)},
	} {
		if _, err := svc.TriageService(context.Background(), req); err == nil {
			t.Errorf("%s must be rejected", name)
		}
	}
}

func TestTriageICMPError(t *testing.T) {
	b := triageBackend(true)
	b.PingErr = backends.BackendError("ping binary missing")
	svc := &CheckService{Backend: b, triageDial: func(context.Context, string, string) (net.Conn, error) { return nil, timeoutError{} }}
	rep, err := svc.TriageService(context.Background(), ServiceTriageRequest{Host: "192.0.2.10", Port: 80})
	if err != nil || rep.ICMP.Status != triageError {
		t.Fatalf("icmp = %+v, err = %v", rep.ICMP, err)
	}
}
