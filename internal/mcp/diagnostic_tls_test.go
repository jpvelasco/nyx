package mcp

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/jpvelasco/nyx/internal/testutil"
)

// TestDiagnosticAndMaintenanceTLSSchemaParity pins #426: every diagnostic
// and maintenance read exposes the same per-call TLS controls as the
// sibling provider reads, and still rejects connection overrides.
func TestDiagnosticAndMaintenanceTLSSchemaParity(t *testing.T) {
	hermeticCreds(t)
	s := NewServerWithLogger(nil)
	bindings := append(diagnosticBindings(), maintenanceBindings()...)
	for _, b := range bindings {
		props := b.tool.InputSchema.Properties
		if props["ca_cert_path"].Type != "string" || props["skip_tls_verify"].Type != "boolean" {
			t.Errorf("%s schema lacks per-call TLS controls: %+v", b.tool.Name, props)
		}
		if !slices.Contains(ToolNames(), b.tool.Name) {
			t.Errorf("%s is not registered", b.tool.Name)
		}
		for _, key := range []string{"host", "site", "api_key"} {
			got, failed := s.dispatchTool(t.Context(), b.tool.Name, map[string]any{key: "other.example"})
			if !failed || !strings.Contains(got, "unsupported") {
				t.Errorf("%s accepted connection override %s: %s", b.tool.Name, key, got)
			}
		}
		for key, value := range map[string]any{"ca_cert_path": true, "skip_tls_verify": "yes"} {
			if got, failed := s.dispatchTool(t.Context(), b.tool.Name, map[string]any{key: value}); !failed || !strings.Contains(got, "must be a") {
				t.Errorf("%s accepted mistyped %s: %s", b.tool.Name, key, got)
			}
		}
	}
}

// TestDiagnosticFirewallTLSPrecedence pins #426 for the OPNsense
// diagnostics: verification is on by default and failures say TLS; an
// explicit per-call CA or bypass works; the per-call CA wins over the
// operator's environment CA, which an empty argument never overwrites.
func TestDiagnosticFirewallTLSPrecedence(t *testing.T) {
	hermeticCreds(t)
	status := http.StatusOK
	firewall, ca := testutil.CASignedServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if status != http.StatusOK {
			w.WriteHeader(status)
			return
		}
		testutil.WriteBody(w, `{"total":1,"current":1,"rowCount":1,"rows":[{"source":"host.example"}]}`)
	}))
	configureDiagnosticFirewall(t, firewall, "")
	s := NewServerWithLogger(nil)
	call := func(args map[string]any) (string, bool) {
		args["search"] = "ESTABLISHED"
		return s.dispatchTool(t.Context(), "opnsense_query_states", args)
	}
	got, failed := call(map[string]any{})
	if !failed || !strings.Contains(got, "tls_verification_failed") || strings.Contains(got, "127.0.0.1") || strings.Contains(got, "fixture") {
		t.Fatalf("default verification must fail as a sanitized TLS error: %s", got)
	}
	if got, failed = call(map[string]any{"ca_cert_path": ca}); failed {
		t.Fatalf("explicit CA: %s", got)
	}
	if got, failed = call(map[string]any{"skip_tls_verify": true}); failed {
		t.Fatalf("explicit bypass: %s", got)
	}
	if got, failed = call(map[string]any{"skip_tls_verify": false}); !failed {
		t.Fatalf("an explicit false must not bypass verification: %s", got)
	}

	t.Setenv("NYX_OPNSENSE_CA_CERT", ca)
	if got, failed = call(map[string]any{"ca_cert_path": ""}); failed {
		t.Fatalf("an empty per-call CA must not overwrite the configured CA: %s", got)
	}
	t.Setenv("NYX_OPNSENSE_CA_CERT", "/nonexistent/ca.pem")
	if got, failed = call(map[string]any{"ca_cert_path": ca}); failed {
		t.Fatalf("the per-call CA must win over the environment CA: %s", got)
	}

	// Capability failures stay distinct from trust failures.
	t.Setenv("NYX_OPNSENSE_CA_CERT", ca)
	for code, want := range map[int]string{http.StatusForbidden: "permission_denied", http.StatusNotFound: "unsupported"} {
		status = code
		if got, failed = call(map[string]any{}); !failed || !strings.Contains(got, want) || strings.Contains(got, "tls_verification_failed") {
			t.Fatalf("status %d = %s, want %s", code, got, want)
		}
	}
}

// TestOmadaReadTLSFlowsFromCall pins #426 for the Omada diagnostics and
// maintenance reads: a per-call CA or bypass reaches the controller, the
// default stays verified, and the maintenance failure names its class.
func TestOmadaReadTLSFlowsFromCall(t *testing.T) {
	hermeticCreds(t)
	controller, ca := testutil.CASignedServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body string
		switch r.URL.Path {
		case "/api/info":
			body = `{"controllerVer":"6.3","apiVer":"1","omadacId":"fixture","configured":true}`
		case "/openapi/authorize/token":
			body = `{"accessToken":"fixture-token"}`
		case "/openapi/v1/fixture/sites":
			body = `[{"id":"site","name":"management"}]`
		case "/openapi/v1/fixture/system/setting/hardware/check-firmware":
			body = `{"update":false,"currentVersion":"1.0","latestVersion":"1.0"}`
		default:
			http.NotFound(w, r)
			return
		}
		testutil.WriteBody(w, `{"errorCode":0,"result":`+body+`}`)
	}))
	configureDiagnosticController(t, controller, "")
	s := NewServerWithLogger(nil)
	for _, name := range []string{"omada_controller_firmware", "omada_pending_devices"} {
		got, failed := s.dispatchTool(t.Context(), name, map[string]any{})
		if !failed || !strings.Contains(got, "tls_verification_failed") || strings.Contains(got, "127.0.0.1") {
			t.Fatalf("%s default verification must fail as a sanitized TLS error: %s", name, got)
		}
	}
	for _, args := range []map[string]any{{"ca_cert_path": ca}, {"skip_tls_verify": true}} {
		if got, failed := s.dispatchTool(t.Context(), "omada_controller_firmware", args); failed || !strings.Contains(got, "up_to_date") {
			t.Fatalf("firmware with %v: %s", args, got)
		}
		got, failed := s.dispatchTool(t.Context(), "omada_pending_devices", args)
		if !failed || strings.Contains(got, "tls_verification_failed") {
			t.Fatalf("pending devices with %v should reach the controller (the fixture has no such path): %s", args, got)
		}
	}
	t.Setenv("NYX_OMADA_CA_CERT", ca)
	if got, failed := s.dispatchTool(t.Context(), "omada_controller_firmware", map[string]any{"ca_cert_path": ""}); failed {
		t.Fatalf("an empty per-call CA must not overwrite the configured CA: %s", got)
	}
}
