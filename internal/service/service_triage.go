package service

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jpvelasco/nyx/internal/models"
)

// Triage step statuses. TCP refusal and TCP timeout are deliberately
// separate: refusal means a host answered, timeout means nothing did.
const (
	triageOpen         = "open"
	triageRefused      = "refused"
	triageTimeout      = "timeout"
	triageError        = "error"
	triageReachable    = "reachable"
	triageUnreachable  = "unreachable"
	triageResponded    = "responded"
	triageTLSError     = "tls_error"
	triageNotRequested = "not_requested"

	defaultTriageTimeout = 5 * time.Second
	maxTriageTimeout     = 15 * time.Second
)

// ServiceTriageRequest names one explicit service endpoint. Scheme and the
// paths are optional: without a scheme no HTTP read is made.
type ServiceTriageRequest struct {
	Host          string
	Port          int
	Scheme        string // "", "http", or "https"
	HealthPath    string // GET path for the health read, default "/"
	ReadinessPath string // optional second GET path
	SkipTLSVerify bool
	Timeout       time.Duration // per read; default 5s, capped at 15s

	// EvidenceSource opts in to read-only host and container-network evidence
	// from one explicit source: "local" (Linux) or a probe name from SpecFile.
	// Empty (the default) collects nothing.
	EvidenceSource string
	SpecFile       string
}

// TriageVantage records where the observations were made from.
type TriageVantage struct {
	Runner      string   `json:"runner"`
	Device      string   `json:"device,omitempty"`
	SourceAddrs []string `json:"source_addrs,omitempty"`
	Gateway     string   `json:"gateway,omitempty"`
	Destination string   `json:"route_destination,omitempty"`
	RouteError  string   `json:"route_error,omitempty"`
}

// TriageICMP is the ICMP echo outcome, composed from the existing ping check.
type TriageICMP struct {
	Status     string    `json:"status"` // reachable | unreachable | error
	Detail     string    `json:"detail,omitempty"`
	ObservedAt time.Time `json:"observed_at"`
	DurationMs int64     `json:"duration_ms"`
}

// TriageTCP is one bounded TCP connect to the explicit port.
type TriageTCP struct {
	Status     string    `json:"status"` // open | refused | timeout | error
	Detail     string    `json:"detail,omitempty"`
	ObservedAt time.Time `json:"observed_at"`
	DurationMs int64     `json:"duration_ms"`
}

// TriageHTTP is one bounded HTTP GET whose body is never read.
type TriageHTTP struct {
	Status     string    `json:"status"` // responded | refused | timeout | tls_error | error | not_requested
	URL        string    `json:"url,omitempty"`
	StatusCode int       `json:"status_code,omitempty"`
	Proxy      string    `json:"proxy,omitempty"`
	Detail     string    `json:"detail,omitempty"`
	ObservedAt time.Time `json:"observed_at"`
	DurationMs int64     `json:"duration_ms"`
}

// TriageInference states that no inference request is ever made.
type TriageInference struct {
	Status string `json:"status"`
	Detail string `json:"detail"`
}

// ServiceTriageReport keeps each layer's outcome separate so one failure is
// never read as another.
type ServiceTriageReport struct {
	Target    string          `json:"target"`
	Vantage   TriageVantage   `json:"vantage"`
	ICMP      TriageICMP      `json:"icmp"`
	TCP       TriageTCP       `json:"tcp"`
	Health    TriageHTTP      `json:"http_health"`
	Readiness TriageHTTP      `json:"http_readiness"`
	Inference TriageInference `json:"inference"`
	Findings  []string        `json:"findings"`
	Evidence  *TriageEvidence `json:"evidence,omitempty"`
	Limits    string          `json:"limits"`
}

const triageLimits = "One ICMP echo, one TCP connect, and at most two HTTP GETs (bodies unread, redirects not followed) from this host only. No scan, flood, inference request, reconnect, or firewall or Docker change. Host and container-network evidence is collected only when an evidence source is named."

// TriageService composes the existing route and ping checks with one bounded
// TCP connect and optional HTTP reads against an explicit endpoint.
func (s *CheckService) TriageService(ctx context.Context, req ServiceTriageRequest) (*ServiceTriageReport, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(req.Host))
	if err != nil {
		return nil, errors.New("host must be an IP address; resolve names first so a DNS failure is not mistaken for a service failure")
	}
	if addr.Zone() != "" {
		return nil, errors.New("host must not carry an IPv6 zone")
	}
	addr = addr.Unmap() // check and use the same normalised address everywhere
	if err := validateTriageTarget(addr); err != nil {
		return nil, err
	}
	for _, path := range []string{req.HealthPath, req.ReadinessPath} {
		if err := validateTriagePath(path); err != nil {
			return nil, err
		}
	}
	if req.Port < 1 || req.Port > 65535 {
		return nil, errors.New("port must be between 1 and 65535")
	}
	if req.Scheme != "" && req.Scheme != "http" && req.Scheme != "https" {
		return nil, errors.New("scheme must be http or https when set")
	}
	timeout := min(max(req.Timeout, 0), maxTriageTimeout)
	if timeout == 0 {
		timeout = defaultTriageTimeout
	}
	var evidenceSrc *evidenceSource
	if req.EvidenceSource != "" {
		src, err := resolveEvidenceSource(req.EvidenceSource, req.SpecFile)
		if err != nil {
			return nil, err
		}
		evidenceSrc = &src
	}
	host := addr.String()
	report := &ServiceTriageReport{
		Target:    net.JoinHostPort(host, strconv.Itoa(req.Port)),
		Vantage:   s.triageVantage(ctx, host),
		ICMP:      s.triageICMP(ctx, host),
		TCP:       s.triageTCP(ctx, hostPort(host, req.Port), timeout),
		Health:    TriageHTTP{Status: triageNotRequested},
		Readiness: TriageHTTP{Status: triageNotRequested},
		Inference: TriageInference{Status: "not_attempted", Detail: "triage never sends inference or other traffic-generating requests"},
		Limits:    triageLimits,
	}
	if req.Scheme != "" {
		report.Health = s.triageHTTP(ctx, req, host, defaultPath(req.HealthPath), timeout)
		if req.ReadinessPath != "" {
			report.Readiness = s.triageHTTP(ctx, req, host, defaultPath(req.ReadinessPath), timeout)
		}
	}
	report.Findings = triageFindings(report)
	if evidenceSrc != nil {
		report.Evidence = s.collectEvidence(ctx, *evidenceSrc, addr, req.Port, timeout)
	}
	return report, nil
}

// metadataIPv6 is a cloud instance-metadata endpoint that is not link-local.
var metadataIPv6 = netip.MustParseAddr("fd00:ec2::254")

// validateTriageTarget refuses addresses that are never legitimate service
// endpoints and are classic SSRF targets (link-local, which includes the
// IPv4 metadata address, plus multicast, unspecified, and the IPv6 metadata
// address). Loopback and private ranges stay allowed: local services and
// LAN hosts are exactly what this tool diagnoses.
func validateTriageTarget(addr netip.Addr) error {
	if addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() || addr == metadataIPv6 {
		return fmt.Errorf("target %s is a link-local, multicast, unspecified, or metadata address and is not a service endpoint", addr)
	}
	return nil
}

// validateTriagePath accepts only a plain absolute URL path so the request
// cannot carry a query, fragment, traversal, or injected control bytes.
func validateTriagePath(path string) error {
	if path == "" {
		return nil
	}
	if len(path) > 256 || strings.ContainsAny(path, "?#\\") || strings.Contains(path, "..") || strings.Contains(strings.ToLower(path), "%2e") || strings.Contains(strings.ToLower(path), "%2f") {
		return errors.New("health_path and readiness_path must be a plain path of at most 256 characters without query, fragment, backslash, or traversal")
	}
	for _, r := range path {
		if r < 0x21 || r == 0x7f {
			return errors.New("health_path and readiness_path must not contain spaces or control characters")
		}
	}
	return nil
}

func hostPort(host string, port int) string { return net.JoinHostPort(host, strconv.Itoa(port)) }

func defaultPath(p string) string {
	if p == "" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		return "/" + p
	}
	return p
}

func (s *CheckService) triageVantage(ctx context.Context, host string) TriageVantage {
	v := TriageVantage{Runner: "local"}
	route := s.CheckRoute(ctx, host)
	if route.Status == models.StatusError {
		v.RouteError = route.Summary
		return v
	}
	v.Device, _ = route.Observed["device"].(string)
	v.Gateway, _ = route.Observed["gateway"].(string)
	v.Destination, _ = route.Observed["destination"].(string)
	if ifaces, err := s.GetInterfaces(ctx); err == nil {
		for _, iface := range ifaces {
			if iface.Name == v.Device {
				v.SourceAddrs = iface.Addrs
			}
		}
	}
	return v
}

func (s *CheckService) triageICMP(ctx context.Context, host string) TriageICMP {
	start := time.Now().UTC()
	res := s.Ping(ctx, host)
	out := TriageICMP{ObservedAt: start, DurationMs: time.Since(start).Milliseconds(), Detail: res.Summary}
	switch reachable, _ := res.Observed["reachable"].(bool); {
	case res.Status == models.StatusError:
		out.Status = triageError
	case reachable:
		out.Status = triageReachable
	default:
		out.Status = triageUnreachable
	}
	return out
}

func (s *CheckService) dialContext() func(context.Context, string, string) (net.Conn, error) {
	if s.triageDial != nil {
		return s.triageDial
	}
	return (&net.Dialer{}).DialContext
}

func (s *CheckService) triageTCP(ctx context.Context, endpoint string, timeout time.Duration) TriageTCP {
	start := time.Now().UTC()
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := s.dialContext()(dctx, "tcp", endpoint)
	out := TriageTCP{ObservedAt: start}
	if err == nil {
		_ = conn.Close()
		out.Status = triageOpen
	} else {
		out.Status, out.Detail = classifyTriageError(err)
	}
	out.DurationMs = time.Since(start).Milliseconds()
	return out
}

func (s *CheckService) triageHTTP(ctx context.Context, req ServiceTriageRequest, host, path string, timeout time.Duration) TriageHTTP {
	target := req.Scheme + "://" + hostPort(host, req.Port) + path
	out := TriageHTTP{URL: target, ObservedAt: time.Now().UTC()}
	transport := &http.Transport{
		Proxy:             http.ProxyFromEnvironment,
		DialContext:       s.dialContext(),
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: req.SkipTLSVerify, MinVersion: tls.VersionTLS12}, // #nosec G402 — opt-in diagnostic flag
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport:     transport,
		Timeout:       timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	hreq, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		out.Status, out.Detail = triageError, err.Error()
		return out
	}
	if proxy, perr := transport.Proxy(hreq); perr == nil && proxy != nil {
		out.Proxy = proxy.Host
	}
	resp, err := client.Do(hreq)
	out.DurationMs = time.Since(out.ObservedAt).Milliseconds()
	if err != nil {
		out.Status, out.Detail = classifyTriageError(err)
		return out
	}
	_ = resp.Body.Close()
	out.Status, out.StatusCode = triageResponded, resp.StatusCode
	return out
}

// classifyTriageError separates a timeout, an active refusal, and a TLS
// failure from every other connection error.
func classifyTriageError(err error) (status, detail string) {
	var verify *tls.CertificateVerificationError
	var record tls.RecordHeaderError
	var netErr net.Error
	text := strings.ToLower(err.Error())
	switch {
	case errors.As(err, &verify), errors.As(err, &record), strings.Contains(text, "tls:"), strings.Contains(text, "x509:"):
		return triageTLSError, err.Error()
	case errors.Is(err, context.DeadlineExceeded), os.IsTimeout(err), errors.As(err, &netErr) && netErr.Timeout():
		return triageTimeout, "no response before the deadline"
	case errors.Is(err, syscall.ECONNREFUSED), strings.Contains(text, "connection refused"), strings.Contains(text, "actively refused"):
		return triageRefused, "connection actively refused"
	}
	return triageError, err.Error()
}

func triageFindings(r *ServiceTriageReport) []string {
	var out []string
	add := func(format string, args ...any) { out = append(out, fmt.Sprintf(format, args...)) }
	switch {
	case r.TCP.Status == triageOpen && r.ICMP.Status != triageReachable:
		add("ICMP did not answer but TCP accepted a connection: ICMP is filtered or the host does not reply to ping. A failed ping alone is not evidence of an outage.")
	case r.TCP.Status == triageRefused:
		add("TCP was actively refused: the host or an intermediate device answered, so the path works but nothing accepts connections on this port (service stopped, wrong port, or a reject rule).")
	case r.TCP.Status == triageTimeout && r.ICMP.Status == triageReachable:
		add("The host answers ICMP but this TCP port gets no response: a firewall drop on this port is more likely than a host outage.")
	case r.TCP.Status == triageTimeout:
		add("TCP timed out and ICMP did not answer: traffic is dropped or the host is down. Check the route and the vantage before concluding the host is offline.")
	case r.TCP.Status == triageError:
		add("TCP failed with an error that is neither a refusal nor a timeout: %s", r.TCP.Detail)
	}
	for _, step := range []struct {
		name string
		h    TriageHTTP
	}{{"health", r.Health}, {"readiness", r.Readiness}} {
		name, h := step.name, step.h
		switch h.Status {
		case triageResponded:
			if h.StatusCode >= 400 {
				add("HTTP %s read returned status %d: the service answered, so connectivity is not the problem.", name, h.StatusCode)
			}
		case triageTLSError:
			add("HTTP %s read failed TLS: %s", name, h.Detail)
		case triageNotRequested:
		default:
			if r.TCP.Status == triageOpen {
				add("TCP is open but the HTTP %s read was %s (%s): the listener may not speak this scheme.", name, h.Status, h.Detail)
			}
		}
	}
	if r.Vantage.RouteError != "" {
		add("The local route lookup failed, so the vantage interface is unknown: %s", r.Vantage.RouteError)
	}
	return out
}
