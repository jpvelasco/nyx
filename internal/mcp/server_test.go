package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jpvelasco/nyx/internal/backends"
	"github.com/jpvelasco/nyx/internal/backends/nmap"
	"github.com/jpvelasco/nyx/internal/backends/system"
	"github.com/jpvelasco/nyx/internal/intent"
	"github.com/jpvelasco/nyx/internal/models"
	"github.com/jpvelasco/nyx/internal/providers"
	"github.com/jpvelasco/nyx/internal/service"
	"github.com/jpvelasco/nyx/internal/testutil"
	"github.com/jpvelasco/nyx/internal/testutil/providerfixture"
	"github.com/jpvelasco/nyx/internal/topology"
)

// hermeticCreds pins the credential-resolution inputs for missing-credential
// tests: all provider env vars empty and an empty temp store, so no local
// ~/.nyx/credentials.json or dev machine env vars leak into assertions.
func hermeticCreds(t *testing.T) {
	t.Helper()
	for _, k := range []string{"OMADA_HOST", "OMADA_CLIENT_ID", "OMADA_CLIENT_SECRET", "OMADA_SITE", "OPNSENSE_HOST", "OPNSENSE_API_KEY", "OPNSENSE_API_SECRET"} {
		t.Setenv(k, "")
	}
	t.Setenv("NYX_CREDENTIALS_FILE", filepath.Join(t.TempDir(), "credentials.json"))
}

// credEnvReaders wires the env-var layer of credential resolution to the real
// process environment so dispatch tests observe the full fallback chain.
func credEnvReaders() (omada, opnsense map[string]func(string) string) {
	omada = map[string]func(string) string{
		"OMADA_HOST": os.Getenv, "OMADA_CLIENT_ID": os.Getenv,
		"OMADA_CLIENT_SECRET": os.Getenv, "OMADA_SITE": os.Getenv,
	}
	opnsense = map[string]func(string) string{
		"OPNSENSE_HOST": os.Getenv, "OPNSENSE_API_KEY": os.Getenv,
		"OPNSENSE_API_SECRET": os.Getenv,
	}
	return omada, opnsense
}

func newTestServer() *Server {
	omada, opnsense := credEnvReaders()
	return &Server{
		reader:          &bytes.Buffer{},
		writer:          &bytes.Buffer{},
		checkSvc:        service.NewCheckService(),
		omadaSvc:        service.NewOmadaService(),
		credEnv:         omada,
		opnsenseCredEnv: opnsense,
	}
}

func TestNewServer(t *testing.T) {
	server := NewServer()
	if server == nil {
		t.Fatal("expected non-nil server")
	}
	if server.reader == nil || server.writer == nil {
		t.Error("NewServer must wire stdin/stdout")
	}
	if server.checkSvc == nil {
		t.Error("NewServer must create a CheckService")
	}
	if server.initialized {
		t.Error("new server must start uninitialized")
	}
}

func TestServe_EndToEnd(t *testing.T) {
	var in bytes.Buffer
	var out bytes.Buffer
	server := &Server{reader: &in, writer: &out, checkSvc: service.NewCheckService()}

	in.WriteString(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}` + "\n")
	in.WriteString(`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}` + "\n")
	in.WriteString(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"nope","arguments":{}}}` + "\n")
	in.WriteString(`{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n")
	in.WriteString(`not-json` + "\n")
	in.WriteString("\n")
	in.WriteString(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"discover_subnet","arguments":{}}}` + "\n")

	if err := server.Serve(context.Background()); err != nil {
		t.Fatalf("Serve returned error: %v", err)
	}

	lines := nonEmptyLines(out.String())
	if len(lines) != 5 {
		t.Fatalf("expected 5 responses, got %d: %q", len(lines), out.String())
	}
	for i, wantID := range []string{"1", "2", "3"} {
		if !strings.Contains(lines[i], `"id":`+wantID) {
			t.Errorf("response %d: expected id %s, got %s", i, wantID, lines[i])
		}
	}
	if !strings.Contains(lines[1], `"tools"`) {
		t.Errorf("tools/list response should contain tools, got %s", lines[1])
	}
	if !strings.Contains(lines[2], `"unknown tool: nope"`) || !strings.Contains(lines[2], `"isError":true`) {
		t.Errorf("expected unknown tool error, got %s", lines[2])
	}
	if !strings.Contains(lines[3], `-32700`) || !strings.Contains(lines[3], `parse error`) {
		t.Errorf("expected parse error for malformed frame, got %s", lines[3])
	}
	if !strings.Contains(lines[4], `"id":4`) {
		t.Errorf("response 4: expected id 4, got %s", lines[4])
	}
	if !strings.Contains(lines[4], `"subnet parameter is required"`) {
		t.Errorf("expected required-param error for discover_subnet, got %s", lines[4])
	}
}

func TestServe_MalformedAndNotificationsSkipped(t *testing.T) {
	var in bytes.Buffer
	var out bytes.Buffer
	server := &Server{reader: &in, writer: &out, checkSvc: service.NewCheckService()}

	in.WriteString(`{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n")
	in.WriteString(`not-json` + "\n")
	in.WriteString("\n")
	in.WriteString(`{"jsonrpc":` + "\n")
	in.WriteString(`{"jsonrpc":"2.0","id":null,"method":"initialize"}` + "\n")

	if err := server.Serve(context.Background()); err != nil {
		t.Fatalf("Serve returned error: %v", err)
	}
	lines := nonEmptyLines(out.String())
	if len(lines) != 2 {
		t.Fatalf("expected 2 parse-error responses, got %d: %q", len(lines), out.String())
	}
	for i, line := range lines {
		if !strings.Contains(line, `-32700`) || !strings.Contains(line, `parse error`) {
			t.Errorf("response %d: expected parse error, got %s", i, line)
		}
		if !strings.Contains(line, `"id":null`) {
			t.Errorf("parse-error response %d must carry a null id, got %s", i, line)
		}
	}
}

func TestServe_OversizedFrame_ParseErrorAndContinue(t *testing.T) {
	var in bytes.Buffer
	var out bytes.Buffer
	server := &Server{reader: &in, writer: &out, checkSvc: service.NewCheckService()}

	// Crossing maxFrameSize mid-chunk (not on a 64KB boundary) exercises the
	// drain-then-error path; a trailing newline lets the drain succeed.
	in.WriteString(strings.Repeat("x", maxFrameSize+64*1024+1) + "\n")
	in.WriteString(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}` + "\n")

	if err := server.Serve(context.Background()); err != nil {
		t.Fatalf("Serve returned error: %v", err)
	}
	lines := nonEmptyLines(out.String())
	if len(lines) != 2 {
		t.Fatalf("expected 2 responses, got %d: %q", len(lines), out.String())
	}
	if !strings.Contains(lines[0], `-32700`) || !strings.Contains(lines[0], `parse error`) {
		t.Errorf("expected parse error for oversized frame, got %s", lines[0])
	}
	if !strings.Contains(lines[1], `"id":1`) {
		t.Errorf("server must keep serving after an oversized frame, got %s", lines[1])
	}
}

func TestServe_NoTrailingNewline(t *testing.T) {
	// The final frame may lack a trailing newline; it must still be processed
	// before Serve returns on EOF.
	var in bytes.Buffer
	var out bytes.Buffer
	server := &Server{reader: &in, writer: &out, checkSvc: service.NewCheckService()}

	in.WriteString(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)

	if err := server.Serve(context.Background()); err != nil {
		t.Fatalf("Serve returned error: %v", err)
	}
	lines := nonEmptyLines(out.String())
	if len(lines) != 1 {
		t.Fatalf("expected 1 response, got %d: %q", len(lines), out.String())
	}
	if !strings.Contains(lines[0], `"id":1`) {
		t.Errorf("final frame without newline must be processed, got %s", lines[0])
	}
}

func TestServe_OversizedFrame_NoTrailingNewline(t *testing.T) {
	// An oversized final frame with no trailing newline: the drain ends at
	// EOF and Serve must terminate cleanly instead of hanging or panicking.
	var in bytes.Buffer
	var out bytes.Buffer
	server := &Server{reader: &in, writer: &out, checkSvc: service.NewCheckService()}

	in.WriteString(strings.Repeat("x", maxFrameSize+64*1024+1))

	if err := server.Serve(context.Background()); err != nil {
		t.Fatalf("Serve returned error: %v", err)
	}
	if out.Len() != 0 {
		t.Errorf("expected no responses for oversized EOF-terminated frame, got %q", out.String())
	}
}

func TestServe_ScannerErrorPropagated(t *testing.T) {
	server := &Server{reader: &failingReader{}, writer: &bytes.Buffer{}, checkSvc: service.NewCheckService()}
	err := server.Serve(context.Background())
	if err == nil {
		t.Fatal("expected error from failing reader")
	}
}

func TestServe_ToolsCallBeforeInitialize(t *testing.T) {
	var in bytes.Buffer
	var out bytes.Buffer
	server := &Server{reader: &in, writer: &out, checkSvc: service.NewCheckService()}
	in.WriteString(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"discover_subnet","arguments":{}}}` + "\n")
	if err := server.Serve(context.Background()); err != nil {
		t.Fatalf("Serve returned error: %v", err)
	}
	lines := nonEmptyLines(out.String())
	if len(lines) != 1 {
		t.Fatalf("expected 1 response, got %d", len(lines))
	}
	if !strings.Contains(lines[0], `-32002`) {
		t.Errorf("expected not-initialized error, got %s", lines[0])
	}
}

func TestHandleInitialize(t *testing.T) {
	req := &jsonRPCRequest{JSONRPC: "2.0", ID: json.RawMessage(`1`), Method: "initialize"}
	resp := newTestServer().handleInitialize(req)
	if resp.Error != nil {
		t.Fatalf("unexpected error: %v", resp.Error)
	}
	if string(resp.ID) != "1" {
		t.Errorf("ID = %s, want 1", resp.ID)
	}
	result, ok := resp.Result.(initializeResult)
	if !ok {
		t.Fatalf("expected initializeResult, got %T", resp.Result)
	}
	if result.ProtocolVersion != "2024-11-05" {
		t.Errorf("protocolVersion = %q", result.ProtocolVersion)
	}
	if _, ok := result.Capabilities["tools"]; !ok {
		t.Error("capabilities should advertise tools")
	}
	if result.ServerInfo.Name != "nyx" {
		t.Errorf("server name = %q", result.ServerInfo.Name)
	}
	if result.ServerInfo.Version == "" {
		t.Error("server version should be set")
	}
}

func TestHandleRequest_SetsInitialized(t *testing.T) {
	server := newTestServer()
	server.handleRequest(context.Background(), &jsonRPCRequest{ID: json.RawMessage(`1`), Method: "initialize"})
	if !server.initialized {
		t.Error("handleRequest(initialize) should set initialized")
	}
}

func TestHandleRequest_UnknownMethod(t *testing.T) {
	resp := newTestServer().handleRequest(context.Background(), &jsonRPCRequest{ID: json.RawMessage(`1`), Method: "bogus"})
	if resp.Error == nil {
		t.Fatal("expected error")
	}
	if resp.Error.Code != -32601 {
		t.Errorf("code = %d, want -32601", resp.Error.Code)
	}
	if !strings.Contains(resp.Error.Message, "bogus") {
		t.Errorf("message = %q", resp.Error.Message)
	}
}

func TestHandleToolsList_NotInitialized(t *testing.T) {
	resp := newTestServer().handleToolsList(&jsonRPCRequest{ID: json.RawMessage(`1`)})
	if resp.Error == nil || resp.Error.Code != -32002 {
		t.Fatalf("expected -32002, got %+v", resp.Error)
	}
}

func TestHandleToolsList_Shape(t *testing.T) {
	server := newTestServer()
	server.handleInitialize(&jsonRPCRequest{ID: json.RawMessage(`1`)})
	resp := server.handleToolsList(&jsonRPCRequest{ID: json.RawMessage(`2`)})
	if resp.Error != nil {
		t.Fatalf("unexpected error: %v", resp.Error)
	}
	list, ok := resp.Result.(toolsListResult)
	if !ok {
		t.Fatalf("expected toolsListResult, got %T", resp.Result)
	}
	if len(list.Tools) != len(ToolNames()) {
		t.Fatalf("expected %d callable tools, got %d", len(ToolNames()), len(list.Tools))
	}
	names := map[string]string{}
	for _, tl := range list.Tools {
		names[tl.Name] = tl.Description
		if tl.InputSchema.Type != "object" {
			t.Errorf("tool %s: schema type = %q", tl.Name, tl.InputSchema.Type)
		}
	}
	for _, want := range []string{"discover_subnet", "check_routes", "check_vpn", "verify_isolation", "run_audit", "load_spec", "get_interfaces", "ping_target", "run_doctor", "provider_list", "credentials_status", "omada_get_info", "omada_list_networks", "omada_list_acls", "omada_list_clients", "omada_inventory", "omada_import", "omada_plan", "omada_apply_acl", "omada_list_port_forwardings", "omada_list_one_to_one_nat", "omada_get_nat_settings", "omada_nat_facts", "omada_get_uplink_info", "omada_list_switch_ports", "omada_list_lan_profiles", "omada_list_gateway_dhcp_users", "omada_get_client_topology", "omada_dhcp_path", "omada_get_dhcp_server_info", "omada_get_dhcp_snoop_status", "omada_list_dhcp_snoops", "omada_list_lan_multicasts", "omada_list_logs", "omada_plan_port", "omada_apply_port_profile", "omada_plan_lan", "omada_apply_lan", "omada_list_ssids", "omada_plan_ssid", "omada_apply_ssid", "omada_get_client_reservation", "omada_plan_client_reservation", "omada_apply_client_reservation", "service_triage", "opnsense_get_info", "opnsense_firewall_log", "opnsense_firewall_log_stats", "opnsense_list_interfaces", "opnsense_list_firewall_rules", "opnsense_get_firewall_rule", "opnsense_list_clients", "opnsense_list_port_forward_rules", "opnsense_list_one_to_one_rules", "opnsense_list_source_nat_rules", "opnsense_list_aliases", "opnsense_get_nat", "opnsense_plan_nat", "opnsense_apply_nat", "opnsense_list_vlans", "opnsense_plan_vlan", "opnsense_apply_vlan", "opnsense_plan_filter", "opnsense_apply_filter", "opnsense_list_services", "opnsense_list_gateways", "opnsense_list_bridges", "opnsense_list_interface_settings", "opnsense_get_dnsmasq_settings", "opnsense_get_unbound_settings", "opnsense_list_unbound_overrides", "opnsense_get_unbound_status", "opnsense_plan_unbound_override", "opnsense_apply_unbound_override", "opnsense_plan_dhcp", "opnsense_apply_dhcp", "opnsense_get_pf_statistics", "opnsense_list_kernel_routes", "opnsense_get_kea_status", "opnsense_list_router_advertisements", "opnsense_list_kea_subnets", "opnsense_list_kea_reservations", "opnsense_list_wireguard_servers", "opnsense_list_wireguard_clients", "opnsense_get_wireguard_status", "opnsense_inventory", "topology"} {
		if _, ok := names[want]; !ok {
			t.Errorf("missing tool %q", want)
		}
	}
	dc := list.Tools[0]
	if len(dc.InputSchema.Required) != 1 || dc.InputSchema.Required[0] != "subnet" {
		t.Errorf("discover_subnet required = %v", dc.InputSchema.Required)
	}
}

// BDD S3.1 — credential arguments are optional in the input schemas: the
// tools/list Required lists carry only the arguments that have no
// env/credential-store fallback. The host argument resolves from
// OMADA_HOST / OPNSENSE_HOST (and the store for credential-bearing
// calls), so it is never required; an agent with configured credentials
// need not pass any connection argument. Runtime validation reports the
// actionable error when every supported source is empty (#170).
func TestHandleToolsList_SchemaCredentialsOptional(t *testing.T) {
	server := newTestServer()
	server.handleInitialize(&jsonRPCRequest{ID: json.RawMessage(`1`)})
	resp := server.handleToolsList(&jsonRPCRequest{ID: json.RawMessage(`2`)})
	list, ok := resp.Result.(toolsListResult)
	if !ok {
		t.Fatalf("expected toolsListResult, got %T", resp.Result)
	}
	byName := map[string]tool{}
	for _, tl := range list.Tools {
		byName[tl.Name] = tl
	}
	for _, name := range []string{"run_audit", "plan_segment", "opnsense_plan_wireguard_peer"} {
		properties := byName[name].InputSchema.Properties
		if properties["skip_tls_verify"].Type != "boolean" || properties["ca_cert_path"].Type != "string" {
			t.Errorf("%s is missing controller TLS options", name)
		}
	}

	// Operation-specific requirements survive; host never appears.
	want := map[string][]string{
		"omada_plan":                    {"spec"},
		"omada_apply_acl":               {"from", "to", "action"},
		"omada_get_uplink_info":         {"device_mac"},
		"omada_list_gateway_dhcp_users": {"gateway_mac"},
		"omada_get_client_topology":     {"client_mac"},
		"omada_get_dhcp_server_info":    {"network_id"},
		"omada_plan_port":               {"switch_mac", "port", "native"},
		"omada_apply_port_profile":      {"switch_mac", "port", "native"},
		"omada_plan_lan":                {"name"},
		"omada_apply_lan":               {"name"},
		"opnsense_get_firewall_rule":    {"uuid"},
		"opnsense_plan_nat":             {"operation"},
		"opnsense_apply_nat":            {"operation"},
	}
	for name, wantReq := range want {
		tl, ok := byName[name]
		if !ok {
			t.Errorf("missing tool %q", name)
			continue
		}
		if got := tl.InputSchema.Required; !equalStrings(got, wantReq) {
			t.Errorf("%s required = %v, want %v", name, got, wantReq)
		}
	}

	// No provider tool may require host: every provider connection argument
	// has a runtime fallback (args → env → credential store), and the
	// options builders report missing configuration when every supported
	// source is empty.
	for name, tl := range byName {
		for _, req := range tl.InputSchema.Required {
			if req == "host" {
				t.Errorf("%s requires host — connection arguments are resolvable at runtime", name)
			}
		}
	}
}

// BDD S3.9 — the NAT mutation schema advertises every argument the request
// parser supports, including the toggle direction control (#171).
func TestHandleToolsList_NatSchemaAdvertisesToggleDisable(t *testing.T) {
	server := newTestServer()
	server.handleInitialize(&jsonRPCRequest{ID: json.RawMessage(`1`)})
	resp := server.handleToolsList(&jsonRPCRequest{ID: json.RawMessage(`2`)})
	list, ok := resp.Result.(toolsListResult)
	if !ok {
		t.Fatalf("expected toolsListResult, got %T", resp.Result)
	}
	found := 0
	for _, tl := range list.Tools {
		if tl.Name != "opnsense_plan_nat" && tl.Name != "opnsense_apply_nat" {
			continue
		}
		found++
		prop, ok := tl.InputSchema.Properties["toggle_disable"]
		if !ok {
			t.Errorf("%s schema omits toggle_disable", tl.Name)
			continue
		}
		if prop.Type != "boolean" {
			t.Errorf("%s toggle_disable type = %q, want boolean", tl.Name, prop.Type)
		}
		if prop.Description == "" {
			t.Errorf("%s toggle_disable should document its default and applicability", tl.Name)
		}
	}
	if found != 2 {
		t.Errorf("expected both NAT tools in the list, found %d", found)
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestHandleToolCall_NotInitialized(t *testing.T) {
	resp := newTestServer().handleToolCall(context.Background(), &jsonRPCRequest{ID: json.RawMessage(`1`)})
	if resp.Error == nil || resp.Error.Code != -32002 {
		t.Fatalf("expected -32002, got %+v", resp.Error)
	}
}

func TestHandleToolCall_Timeout(t *testing.T) {
	old := toolCallTimeout
	toolCallTimeout = 50 * time.Millisecond
	defer func() { toolCallTimeout = old }()

	svc := &blockingOmadaSvc{started: make(chan struct{})}
	server := &Server{reader: &bytes.Buffer{}, writer: &bytes.Buffer{}, checkSvc: service.NewCheckService(), omadaSvc: svc}
	server.initialized = true
	useInfoStub(server)

	resp := server.handleToolCall(context.Background(), &jsonRPCRequest{
		ID:     json.RawMessage(`9`),
		Params: json.RawMessage(`{"name":"omada_get_info","arguments":{"host":"omada.local"}}`),
	})
	if resp.Error == nil || resp.Error.Code != -32000 {
		t.Fatalf("expected -32000 timeout error, got %+v", resp.Error)
	}
	if !strings.Contains(resp.Error.Message, "timed out after") || !strings.Contains(resp.Error.Message, "omada_get_info") {
		t.Errorf("message = %q", resp.Error.Message)
	}
	if string(resp.ID) != "9" {
		t.Errorf("ID = %s, want 9", resp.ID)
	}
}

func TestServe_ContinuesAfterToolCallTimeout(t *testing.T) {
	old := toolCallTimeout
	toolCallTimeout = 50 * time.Millisecond
	defer func() { toolCallTimeout = old }()

	var in bytes.Buffer
	var out bytes.Buffer
	server := &Server{reader: &in, writer: &out, checkSvc: service.NewCheckService(), omadaSvc: &blockingOmadaSvc{started: make(chan struct{})}}
	useInfoStub(server)
	server.initialized = true

	in.WriteString(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"omada_get_info","arguments":{"host":"omada.local"}}}` + "\n")
	in.WriteString(`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}` + "\n")

	if err := server.Serve(context.Background()); err != nil {
		t.Fatalf("Serve returned error: %v", err)
	}
	lines := nonEmptyLines(out.String())
	if len(lines) != 2 {
		t.Fatalf("expected 2 responses, got %d: %q", len(lines), out.String())
	}
	if !strings.Contains(lines[0], `-32000`) {
		t.Errorf("expected timeout error for hung tool call, got %s", lines[0])
	}
	if !strings.Contains(lines[1], `"id":2`) || !strings.Contains(lines[1], `"tools"`) {
		t.Errorf("server must stay responsive after a timeout, got %s", lines[1])
	}
}

func TestHandleToolCall_InvalidParams(t *testing.T) {
	server := newTestServer()
	server.initialized = true
	resp := server.handleToolCall(context.Background(), &jsonRPCRequest{ID: json.RawMessage(`1`), Params: json.RawMessage(`not-json`)})
	if resp.Error == nil || resp.Error.Code != -32602 {
		t.Fatalf("expected -32602, got %+v", resp.Error)
	}
}

func TestHandleToolCall_SuccessShape(t *testing.T) {
	server := newTestServer()
	server.initialized = true
	resp := server.handleToolCall(context.Background(), &jsonRPCRequest{
		ID:     json.RawMessage(`5`),
		Params: json.RawMessage(`{"name":"load_spec","arguments":{"spec_file":"` + strings.ReplaceAll(filepath.Join(t.TempDir(), "missing.yaml"), `\`, `\\`) + `"}}`),
	})
	if resp.Error != nil {
		t.Fatalf("unexpected json-rpc error: %v", resp.Error)
	}
	result, ok := resp.Result.(toolCallResult)
	if !ok {
		t.Fatalf("expected toolCallResult, got %T", resp.Result)
	}
	if !result.IsError {
		t.Error("load_spec of missing file should be a tool error")
	}
	if len(result.Content) != 1 || result.Content[0].Type != "text" {
		t.Errorf("content = %+v", result.Content)
	}
}

func TestDispatchDiscoverSubnet_EmptySubnet(t *testing.T) {
	text, isErr := newTestServer().DispatchToolForTest(context.Background(), "discover_subnet", map[string]interface{}{})
	if !isErr || !strings.Contains(text, "subnet parameter") {
		t.Errorf("got (%q, %v)", text, isErr)
	}
}

func TestDispatchDiscoverSubnet_TimingRange(t *testing.T) {
	text, isErr := newTestServer().DispatchToolForTest(context.Background(), "discover_subnet", map[string]interface{}{
		"subnet":        "not-a-cidr",
		"scan_timing":   3.0,
		"scan_min_rate": 100.0,
	})
	if !isErr {
		t.Fatal("expected error for invalid CIDR before nmap spawn")
	}
	if !strings.Contains(text, "discovery failed") {
		t.Errorf("text = %q", text)
	}
}

func TestDispatchDiscoverSubnet_UnknownProbes(t *testing.T) {
	text, isErr := newTestServer().DispatchToolForTest(context.Background(), "discover_subnet", map[string]interface{}{
		"subnet":      "203.0.113.0/24",
		"scan_probes": "bogus",
	})
	if !isErr || !strings.Contains(text, "unknown probe set") {
		t.Errorf("got (%q, %v), want unknown probe set error", text, isErr)
	}
}

func TestDispatchDiscoverSubnet_ArpNotAttached(t *testing.T) {
	text, isErr := newTestServer().DispatchToolForTest(context.Background(), "discover_subnet", map[string]interface{}{
		"subnet":      "203.0.113.0/24",
		"scan_probes": "arp",
	})
	if !isErr || !strings.Contains(text, "directly-attached") {
		t.Errorf("got (%q, %v), want directly-attached error", text, isErr)
	}
}

func TestDispatchDiscoverSubnet_ArpInvalidSubnet(t *testing.T) {
	text, isErr := newTestServer().DispatchToolForTest(context.Background(), "discover_subnet", map[string]interface{}{
		"subnet":      "not-a-cidr",
		"scan_probes": "arp",
	})
	if !isErr || !strings.Contains(text, "invalid CIDR") {
		t.Errorf("got (%q, %v), want invalid CIDR error", text, isErr)
	}
}

func TestDispatchDiscoverSubnet_IcmpProbeSet(t *testing.T) {
	if !nmap.Available() {
		t.Skip("nmap not available")
	}
	text, isErr := newTestServer().DispatchToolForTest(context.Background(), "discover_subnet", map[string]interface{}{
		"subnet":      "127.0.0.1/32",
		"scan_probes": "icmp",
	})
	if isErr {
		t.Fatalf("unexpected error: %s", text)
	}
	if !strings.Contains(text, "hosts") {
		t.Errorf("text = %q, want hosts in result", text)
	}
}

func TestDispatchDiscoverSubnet_AutoProbeSet(t *testing.T) {
	if !nmap.Available() {
		t.Skip("nmap not available")
	}
	text, isErr := newTestServer().DispatchToolForTest(context.Background(), "discover_subnet", map[string]interface{}{
		"subnet": "127.0.0.1/32",
	})
	if isErr {
		t.Fatalf("unexpected error: %s", text)
	}
	if !strings.Contains(text, "hosts") {
		t.Errorf("text = %q, want hosts in result", text)
	}
}

func TestDispatchCheckRoutes_EmptyTarget(t *testing.T) {
	text, isErr := newTestServer().DispatchToolForTest(context.Background(), "check_routes", map[string]interface{}{})
	if !isErr || !strings.Contains(text, "target parameter") {
		t.Errorf("got (%q, %v)", text, isErr)
	}
}

func TestDispatchCheckRoutes_ValidTarget(t *testing.T) {
	text, isErr := newTestServer().DispatchToolForTest(context.Background(), "check_routes", map[string]interface{}{
		"target": "127.0.0.1",
	})
	if isErr {
		t.Fatalf("unexpected error: %s", text)
	}
	if !strings.Contains(text, `"target": "127.0.0.1"`) {
		t.Errorf("result should reference target: %s", text)
	}
}

func TestDispatchCheckRoutes_BackendError(t *testing.T) {
	server := &Server{reader: &bytes.Buffer{}, writer: &bytes.Buffer{}, checkSvc: &service.CheckService{Backend: errBackend{}}}
	text, isErr := server.DispatchToolForTest(context.Background(), "check_routes", map[string]interface{}{"target": "10.0.0.1"})
	if !isErr {
		t.Fatal("expected error flag for backend failure")
	}
	if !strings.Contains(text, "failed to get route") {
		t.Errorf("expected route failure text, got: %s", text)
	}
}

func TestDispatchCheckVPN_BackendError(t *testing.T) {
	server := &Server{checkSvc: &service.CheckService{Backend: errBackend{}}}
	text, isErr := server.DispatchToolForTest(context.Background(), "check_vpn", map[string]interface{}{"target": "10.0.0.1"})
	if !isErr {
		t.Fatal("expected error for backend failure")
	}
	if !strings.Contains(text, "failed to get route") {
		t.Errorf("error = %q", text)
	}
}

func TestDispatchCheckVPN_EmptyTarget(t *testing.T) {
	text, isErr := newTestServer().DispatchToolForTest(context.Background(), "check_vpn", map[string]interface{}{})
	if !isErr || !strings.Contains(text, "target parameter is required") {
		t.Errorf("got (%q, %v)", text, isErr)
	}
}

func TestDispatchCheckVPN_Routes(t *testing.T) {
	text, isErr := newTestServer().DispatchToolForTest(context.Background(), "check_vpn", map[string]interface{}{
		"target": "127.0.0.1",
	})
	if isErr {
		t.Fatalf("unexpected error: %s", text)
	}
	if !strings.Contains(text, `"target": "127.0.0.1"`) {
		t.Errorf("result should reference target: %s", text)
	}
}

func TestDispatchVerifyIsolation_MissingParams(t *testing.T) {
	server := newTestServer()
	if text, isErr := server.DispatchToolForTest(context.Background(), "verify_isolation", map[string]interface{}{}); !isErr || !strings.Contains(text, "from parameter") {
		t.Errorf("from-missing: (%q, %v)", text, isErr)
	}
	if text, isErr := server.DispatchToolForTest(context.Background(), "verify_isolation", map[string]interface{}{"from": "lan"}); !isErr || !strings.Contains(text, "to parameter") {
		t.Errorf("to-missing: (%q, %v)", text, isErr)
	}
}

func TestDispatchVerifyIsolation_NilSpecUsesPing(t *testing.T) {
	text, isErr := newTestServer().DispatchToolForTest(context.Background(), "verify_isolation", map[string]interface{}{
		"from": "lan",
		"to":   "127.0.0.1",
	})
	if isErr {
		t.Fatalf("unexpected error: %s", text)
	}
	if !strings.Contains(text, `"reachable"`) {
		t.Errorf("expected ping result, got: %s", text)
	}
}

func TestDispatchVerifyIsolation_BadSpecFile(t *testing.T) {
	text, isErr := newTestServer().DispatchToolForTest(context.Background(), "verify_isolation", map[string]interface{}{
		"from":      "lan",
		"to":        "iot",
		"spec_file": filepath.Join(t.TempDir(), "missing.yaml"),
	})
	if !isErr || !strings.Contains(text, "failed to load spec") {
		t.Errorf("got (%q, %v)", text, isErr)
	}
}

func TestDispatchVerifyIsolation_WithSpecFile(t *testing.T) {
	sp, err := os.CreateTemp(t.TempDir(), "spec-*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sp.WriteString(`version: 1
site: test
networks:
  - name: lan
    cidr: 127.0.0.1/32
  - name: iot
    cidr: 127.0.0.2/32
assertions:
  - type: isolation
    from: lan
    to: iot
    expect: deny
`); err != nil {
		t.Fatal(err)
	}
	if err := sp.Close(); err != nil {
		t.Fatal(err)
	}
	text, isErr := newTestServer().DispatchToolForTest(context.Background(), "verify_isolation", map[string]interface{}{
		"from":      "lan",
		"to":        "iot",
		"spec_file": sp.Name(),
	})
	if isErr {
		t.Fatalf("unexpected error: %s", text)
	}
	if !strings.Contains(text, `"check_type": "isolation"`) {
		t.Errorf("expected isolation finding, got: %s", text)
	}
}

func TestDispatchRunAudit_MissingAndBadSpecs(t *testing.T) {
	server := newTestServer()
	if text, isErr := server.DispatchToolForTest(context.Background(), "run_audit", map[string]interface{}{}); !isErr || !strings.Contains(text, "spec_file parameter") {
		t.Errorf("missing: (%q, %v)", text, isErr)
	}
	if text, isErr := server.DispatchToolForTest(context.Background(), "run_audit", map[string]interface{}{"spec_file": filepath.Join(t.TempDir(), "missing.yaml")}); !isErr || !strings.Contains(text, "failed to load spec") {
		t.Errorf("bad spec: (%q, %v)", text, isErr)
	}
}

func TestRunAuditControllerTLS(t *testing.T) {
	hermeticCreds(t)
	firewall, ca := testutil.CASignedServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/firewall/filter/search_rule" {
			t.Errorf("unexpected request %s", r.URL.Path)
		}
		testutil.WriteBody(w, `{"rows":[],"total":0}`)
	}))
	t.Setenv("OPNSENSE_HOST", strings.TrimPrefix(firewall, "https://"))
	t.Setenv("OPNSENSE_API_KEY", "fixture")
	t.Setenv("OPNSENSE_API_SECRET", "fixture")
	spec := filepath.Join(t.TempDir(), "audit.yaml")
	if err := os.WriteFile(spec, []byte("version: 1\nsite: test\nassertions:\n  - type: acl_drift\n    provider: opnsense\n"), 0600); err != nil {
		t.Fatal(err)
	}
	s := newTestServer()
	for _, tc := range []struct {
		args map[string]any
		want models.Status
	}{
		{map[string]any{"skip_tls_verify": true}, models.StatusPass},
		{map[string]any{"ca_cert_path": ca}, models.StatusPass},
		{map[string]any{}, models.StatusWarn},
	} {
		tc.args["spec_file"] = spec
		text, failed := s.dispatchTool(t.Context(), "run_audit", tc.args)
		var report models.AuditReport
		if failed || json.Unmarshal([]byte(text), &report) != nil || len(report.Findings) != 1 || report.Findings[0].Status != tc.want {
			t.Fatalf("expected ACL drift status %s, got %s", tc.want, text)
		}
	}
}

func TestDispatchLoadSpec(t *testing.T) {
	server := newTestServer()
	if text, isErr := server.DispatchToolForTest(context.Background(), "load_spec", map[string]interface{}{}); !isErr || !strings.Contains(text, "spec_file parameter") {
		t.Errorf("missing: (%q, %v)", text, isErr)
	}
	sp, err := os.CreateTemp(t.TempDir(), "spec-*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sp.WriteString("version: 1\nsite: test\n"); err != nil {
		t.Fatal(err)
	}
	if err := sp.Close(); err != nil {
		t.Fatal(err)
	}
	text, isErr := server.DispatchToolForTest(context.Background(), "load_spec", map[string]interface{}{"spec_file": sp.Name()})
	if isErr {
		t.Fatalf("unexpected error: %s", text)
	}
	if !strings.Contains(text, `"site": "test"`) {
		t.Errorf("expected parsed spec, got: %s", text)
	}
}

func TestDispatchGetInterfaces(t *testing.T) {
	text, isErr := newTestServer().DispatchToolForTest(context.Background(), "get_interfaces", map[string]interface{}{})
	if isErr {
		t.Fatalf("unexpected error: %s", text)
	}
	if !strings.Contains(text, `"`+"name"+`"`) {
		t.Errorf("expected interfaces JSON, got: %s", text)
	}
}

func TestDispatchPingTarget(t *testing.T) {
	text, isErr := newTestServer().DispatchToolForTest(context.Background(), "ping_target", map[string]interface{}{
		"target": "127.0.0.1",
	})
	if isErr {
		t.Fatalf("unexpected error: %s", text)
	}
	if !strings.Contains(text, `"reachable"`) {
		t.Errorf("expected ping result, got: %s", text)
	}
}

func TestDispatchPingTarget_CancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	text, isErr := newTestServer().DispatchToolForTest(ctx, "ping_target", map[string]interface{}{
		"target": "127.0.0.1",
	})
	if !isErr {
		t.Fatal("expected error for cancelled context")
	}
	if !strings.Contains(text, "ping failed") {
		t.Errorf("error = %q", text)
	}
}

func TestDispatchPingTarget_EmptyTarget(t *testing.T) {
	text, isErr := newTestServer().DispatchToolForTest(context.Background(), "ping_target", map[string]interface{}{})
	if !isErr || !strings.Contains(text, "target parameter") {
		t.Errorf("got (%q, %v)", text, isErr)
	}
}

func TestDispatchVerifyIsolation_PingError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	text, isErr := newTestServer().DispatchToolForTest(ctx, "verify_isolation", map[string]interface{}{
		"from": "lan",
		"to":   "127.0.0.1",
	})
	if isErr {
		t.Fatalf("unexpected error: %s", text)
	}
	if !strings.Contains(text, "could not determine isolation") {
		t.Errorf("expected warn result, got: %s", text)
	}
}

func TestDispatchProviderList_RegisteredProviders(t *testing.T) {
	providerfixture.IsolateProviders(t)
	if err := providers.Register(&dummyProvider{}); err != nil {
		t.Fatal(err)
	}
	text, isErr := newTestServer().DispatchToolForTest(context.Background(), "provider_list", map[string]interface{}{})
	if isErr {
		t.Fatalf("unexpected error: %s", text)
	}
	if !strings.Contains(text, `"name": "dummy"`) || !strings.Contains(text, `"capabilities"`) {
		t.Errorf("expected registered provider in list, got: %s", text)
	}
}

func TestDispatchRunDoctor(t *testing.T) {
	if text, isErr := newTestServer().DispatchToolForTest(context.Background(), "run_doctor", map[string]interface{}{}); isErr {
		t.Fatalf("unexpected error: %s", text)
	}
}

func TestDispatchRunDoctor_WithSpecFile(t *testing.T) {
	sp, err := os.CreateTemp(t.TempDir(), "spec-*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sp.WriteString("version: 1\nsite: test\nprobes:\n  - name: p1\n    host: 192.0.2.1\n    user: admin\n"); err != nil {
		t.Fatal(err)
	}
	if err := sp.Close(); err != nil {
		t.Fatal(err)
	}
	text, isErr := newTestServer().DispatchToolForTest(context.Background(), "run_doctor", map[string]interface{}{
		"spec_file": sp.Name(),
	})
	if isErr {
		t.Fatalf("unexpected error: %s", text)
	}
	if !strings.Contains(text, "spec_file") || !strings.Contains(text, "nmap_installed") || !strings.Contains(text, "probe_reachable") {
		t.Errorf("expected nmap + spec + probe checks, got: %s", text)
	}
}

func TestDispatchRunDoctor_MissingSpecFile(t *testing.T) {
	text, isErr := newTestServer().DispatchToolForTest(context.Background(), "run_doctor", map[string]interface{}{
		"spec_file": filepath.Join(t.TempDir(), "missing.yaml"),
	})
	if isErr {
		t.Fatalf("unexpected error: %s", text)
	}
	if !strings.Contains(text, "cannot read spec file") {
		t.Errorf("expected spec failure finding, got: %s", text)
	}
}

func TestDispatchProviderList(t *testing.T) {
	text, isErr := newTestServer().DispatchToolForTest(context.Background(), "provider_list", map[string]interface{}{})
	if isErr {
		t.Fatalf("unexpected error: %s", text)
	}
	if !strings.Contains(text, `"capabilities"`) && !strings.Contains(text, `[]`) {
		t.Errorf("expected provider list JSON, got: %s", text)
	}
}

func TestDispatchUnknownTool(t *testing.T) {
	text, isErr := newTestServer().DispatchToolForTest(context.Background(), "bogus", map[string]interface{}{})
	if !isErr || !strings.Contains(text, "unknown tool") {
		t.Errorf("got (%q, %v)", text, isErr)
	}
}

func TestToJSON(t *testing.T) {
	text := toJSON(map[string]int{"a": 1})
	if !strings.Contains(text, `"a": 1`) {
		t.Errorf("text = %q", text)
	}
}

func TestToJSON_MarshalError(t *testing.T) {
	text := toJSON(make(chan int))
	if !strings.Contains(text, "json marshal error") {
		t.Errorf("expected marshal error text, got %q", text)
	}
}

func TestDispatchGetInterfaces_BackendError(t *testing.T) {
	server := &Server{checkSvc: &service.CheckService{Backend: errBackend{}}}
	text, isErr := server.DispatchToolForTest(context.Background(), "get_interfaces", map[string]interface{}{})
	if !isErr {
		t.Fatal("expected error for backend failure")
	}
	if !strings.Contains(text, "failed to get interfaces") {
		t.Errorf("error = %q", text)
	}
}

func TestDispatchOmadaGetInfo_MissingHost(t *testing.T) {
	hermeticCreds(t)
	text, isErr := newTestServer().DispatchToolForTest(context.Background(), "omada_get_info", map[string]interface{}{})
	if !isErr || !strings.Contains(text, "host parameter is required") {
		t.Errorf("got (%q, %v)", text, isErr)
	}
}

func TestDispatchOmadaGetInfo_Success(t *testing.T) {
	stub := &stubOmadaSvc{info: &service.OmadaInfo{Provider: "omada", Version: "6.4.5.1", APIVersion: "2.0", OmadaCID: "abc123", Configured: true}}
	server := serverWithOmadaStub(stub)
	text, isErr := server.DispatchToolForTest(context.Background(), "omada_get_info", map[string]interface{}{
		"host":            "omada.local",
		"skip_tls_verify": true,
		"ca_cert_path":    "ca.pem",
	})
	if isErr {
		t.Fatalf("unexpected error: %s", text)
	}
	if !strings.Contains(text, `"provider": "omada"`) || !strings.Contains(text, `"version": "6.4.5.1"`) {
		t.Errorf("expected info JSON, got: %s", text)
	}
	if stub.calls != 1 {
		t.Errorf("service calls = %d, want 1", stub.calls)
	}
	if stub.lastOpts.Host != "omada.local" || !stub.lastOpts.SkipTLSVerify || stub.lastOpts.CACertPath != "ca.pem" {
		t.Errorf("options = %+v", stub.lastOpts)
	}
	if stub.lastOpts.ClientSecret != "" {
		t.Error("get_info must not carry credentials")
	}
}

func TestDispatchOmadaGetInfo_ServiceError(t *testing.T) {
	stub := &stubOmadaSvc{err: errors.New("connection refused")}
	text, isErr := serverWithOmadaStub(stub).DispatchToolForTest(context.Background(), "omada_get_info", map[string]interface{}{
		"host": "omada.local",
	})
	if !isErr || !strings.Contains(text, "omada info request failed") {
		t.Errorf("got (%q, %v)", text, isErr)
	}
}

func TestDispatchOmadaListNetworks_MissingCredentials(t *testing.T) {
	hermeticCreds(t)
	text, isErr := newTestServer().DispatchToolForTest(context.Background(), "omada_list_networks", map[string]interface{}{
		"host": "omada.local",
	})
	if !isErr || !strings.Contains(text, "client_id and client_secret parameters are required") {
		t.Errorf("got (%q, %v)", text, isErr)
	}
}

func TestDispatchOmadaListNetworks_Success(t *testing.T) {
	stub := &stubOmadaSvc{networks: []service.OmadaNetwork{
		{ID: "n1", Name: "Trusted", VLANID: 10, CIDR: "10.0.10.0/24", Gateway: "10.0.10.1", DHCPEnabled: true},
	}}
	server := serverWithOmadaStub(stub)
	text, isErr := server.DispatchToolForTest(context.Background(), "omada_list_networks", map[string]interface{}{
		"host":          "omada.local",
		"client_id":     "cid-1",
		"client_secret": "pw",
		"site":          "HQ",
	})
	if isErr {
		t.Fatalf("unexpected error: %s", text)
	}
	if !strings.Contains(text, `"name": "Trusted"`) || !strings.Contains(text, `"cidr": "10.0.10.0/24"`) {
		t.Errorf("expected network JSON, got: %s", text)
	}
	if stub.calls != 1 {
		t.Errorf("service calls = %d, want 1", stub.calls)
	}
	if stub.lastOpts.Host != "omada.local" || stub.lastOpts.ClientID != "cid-1" || stub.lastOpts.ClientSecret != "pw" || stub.lastOpts.Site != "HQ" {
		t.Errorf("options = %+v", stub.lastOpts)
	}
	if strings.Contains(text, "pw") {
		t.Error("tool output must not echo the client secret")
	}
}

func TestDispatchOmadaListGatewayDHCPUsers(t *testing.T) {
	stub := &stubOmadaSvc{dhcpUsers: []service.OmadaGatewayDHCPUser{
		{IP: "10.0.10.20", MAC: "aa-bb-cc-dd-ee-01", NetworkName: "Trusted"},
	}}
	text, isErr := serverWithOmadaStub(stub).DispatchToolForTest(context.Background(), "omada_list_gateway_dhcp_users", map[string]interface{}{
		"host": "omada.local", "client_id": "cid-1", "client_secret": "pw", "gateway_mac": "aa:bb:cc:dd:ee:00",
	})
	if isErr || !strings.Contains(text, `"ip": "10.0.10.20"`) || stub.lastGWMAC != "aa:bb:cc:dd:ee:00" {
		t.Fatalf("got (%q, %v) lastMAC=%q", text, isErr, stub.lastGWMAC)
	}
	text, isErr = serverWithOmadaStub(stub).DispatchToolForTest(context.Background(), "omada_list_gateway_dhcp_users", map[string]interface{}{
		"host": "omada.local", "client_id": "cid-1", "client_secret": "pw",
	})
	if !isErr || !strings.Contains(text, "gateway_mac parameter is required") {
		t.Errorf("missing mac = (%q, %v)", text, isErr)
	}
}

func TestDispatchOmadaGetClientTopology(t *testing.T) {
	stub := &stubOmadaSvc{topoNodes: []service.OmadaClientTopologyNode{
		{NodeType: "clientNode", MAC: "aa-bb-cc-dd-ee-01", SwitchPort: "8"},
	}}
	text, isErr := serverWithOmadaStub(stub).DispatchToolForTest(context.Background(), "omada_get_client_topology", map[string]interface{}{
		"host": "omada.local", "client_id": "cid-1", "client_secret": "pw", "client_mac": "aa:bb:cc:dd:ee:01",
	})
	if isErr || !strings.Contains(text, `"switch_port": "8"`) || stub.lastClientMAC != "aa:bb:cc:dd:ee:01" {
		t.Fatalf("got (%q, %v) lastMAC=%q", text, isErr, stub.lastClientMAC)
	}
	text, isErr = serverWithOmadaStub(stub).DispatchToolForTest(context.Background(), "omada_get_client_topology", map[string]interface{}{
		"host": "omada.local", "client_id": "cid-1", "client_secret": "pw",
	})
	if !isErr || !strings.Contains(text, "client_mac parameter is required") {
		t.Errorf("missing mac = (%q, %v)", text, isErr)
	}
	errStub := &stubOmadaSvc{err: errors.New("controller down")}
	text, isErr = serverWithOmadaStub(errStub).DispatchToolForTest(context.Background(), "omada_get_client_topology", map[string]interface{}{
		"host": "omada.local", "client_id": "cid-1", "client_secret": "pw", "client_mac": "aa:bb:cc:dd:ee:01",
	})
	if !isErr || !strings.Contains(text, "omada client topology request failed") {
		t.Errorf("service err = (%q, %v)", text, isErr)
	}
}

func TestDispatchOmadaDHCPExtras(t *testing.T) {
	twelve := 12
	stub := &stubOmadaSvc{
		dhcpInfo:    &service.OmadaDHCPServerInfo{NetworkID: "n1", AvailabilityKnown: true, AvailableIPs: &twelve},
		snoopStatus: &service.OmadaDHCPSnoopStatus{Enabled: true},
		snoopRules:  []service.OmadaDHCPSnoopRule{{Name: "trust", Enabled: true}},
		multicasts:  []service.OmadaLANMulticastRule{{Name: "ssdp", Enabled: true}},
	}
	args := map[string]interface{}{"host": "omada.local", "client_id": "cid-1", "client_secret": "pw"}
	text, isErr := serverWithOmadaStub(stub).DispatchToolForTest(context.Background(), "omada_get_dhcp_server_info", map[string]interface{}{
		"host": "omada.local", "client_id": "cid-1", "client_secret": "pw", "network_id": "n1",
	})
	if isErr || !strings.Contains(text, `"available_ips": 12`) {
		t.Fatalf("server info = (%q, %v)", text, isErr)
	}
	text, isErr = serverWithOmadaStub(stub).DispatchToolForTest(context.Background(), "omada_get_dhcp_snoop_status", args)
	if isErr || !strings.Contains(text, `"enabled": true`) {
		t.Fatalf("snoop status = (%q, %v)", text, isErr)
	}
	text, isErr = serverWithOmadaStub(stub).DispatchToolForTest(context.Background(), "omada_list_dhcp_snoops", args)
	if isErr || !strings.Contains(text, "trust") {
		t.Fatalf("snoop rules = (%q, %v)", text, isErr)
	}
	text, isErr = serverWithOmadaStub(stub).DispatchToolForTest(context.Background(), "omada_list_lan_multicasts", args)
	if isErr || !strings.Contains(text, "ssdp") {
		t.Fatalf("multicasts = (%q, %v)", text, isErr)
	}
	text, isErr = serverWithOmadaStub(stub).DispatchToolForTest(context.Background(), "omada_get_dhcp_server_info", args)
	if !isErr || !strings.Contains(text, "network_id parameter is required") {
		t.Errorf("missing network_id = (%q, %v)", text, isErr)
	}
	errStub := &stubOmadaSvc{err: errors.New("controller down")}
	for _, tool := range []string{"omada_get_dhcp_server_info", "omada_get_dhcp_snoop_status", "omada_list_dhcp_snoops", "omada_list_lan_multicasts"} {
		in := map[string]interface{}{"host": "omada.local", "client_id": "cid-1", "client_secret": "pw", "network_id": "n1"}
		text, isErr = serverWithOmadaStub(errStub).DispatchToolForTest(context.Background(), tool, in)
		if !isErr || !strings.Contains(text, "request failed") {
			t.Errorf("%s err = (%q, %v)", tool, text, isErr)
		}
	}
}

func TestDispatchOmadaDHCPPath(t *testing.T) {
	stub := &stubOmadaSvc{dhcpPath: &service.OmadaDHCPPathReport{
		Verdicts: []string{"client has no lease on the gateway table"},
	}}
	text, isErr := serverWithOmadaStub(stub).DispatchToolForTest(context.Background(), "omada_dhcp_path", map[string]interface{}{
		"host": "omada.local", "client_id": "cid-1", "client_secret": "pw", "client_mac": "aa:bb:cc:dd:ee:01",
	})
	if isErr || !strings.Contains(text, "no lease") || stub.lastPathReq.ClientMAC != "aa:bb:cc:dd:ee:01" {
		t.Fatalf("got (%q, %v) req=%+v", text, isErr, stub.lastPathReq)
	}
	errStub := &stubOmadaSvc{err: errors.New("compose failed")}
	text, isErr = serverWithOmadaStub(errStub).DispatchToolForTest(context.Background(), "omada_dhcp_path", map[string]interface{}{
		"host": "omada.local", "client_id": "cid-1", "client_secret": "pw", "client_mac": "aa:bb:cc:dd:ee:01",
	})
	if !isErr || !strings.Contains(text, "omada DHCP path request failed") {
		t.Errorf("service err = (%q, %v)", text, isErr)
	}
}

func TestDispatchOmadaListNetworks_ServiceError(t *testing.T) {
	stub := &stubOmadaSvc{err: errors.New("site not found")}
	text, isErr := serverWithOmadaStub(stub).DispatchToolForTest(context.Background(), "omada_list_networks", map[string]interface{}{
		"host":          "omada.local",
		"client_id":     "cid-1",
		"client_secret": "pw",
	})
	if !isErr || !strings.Contains(text, "omada networks request failed") {
		t.Errorf("got (%q, %v)", text, isErr)
	}
}

func TestDispatchOmadaListACLs_Success(t *testing.T) {
	stub := &stubOmadaSvc{acls: []service.OmadaACLRule{
		{ID: "a1", Name: "Block IoT", Enabled: true, Policy: "drop", SourceName: "iot", DestName: "trusted"},
	}}
	text, isErr := serverWithOmadaStub(stub).DispatchToolForTest(context.Background(), "omada_list_acls", map[string]interface{}{
		"host":          "omada.local",
		"client_id":     "cid-1",
		"client_secret": "pw",
	})
	if isErr {
		t.Fatalf("unexpected error: %s", text)
	}
	if !strings.Contains(text, `"policy": "drop"`) || !strings.Contains(text, `"source_name": "iot"`) {
		t.Errorf("expected ACL JSON, got: %s", text)
	}
}

func TestDispatchOmadaListACLs_ServiceError(t *testing.T) {
	stub := &stubOmadaSvc{err: errors.New("no ACL endpoint")}
	text, isErr := serverWithOmadaStub(stub).DispatchToolForTest(context.Background(), "omada_list_acls", map[string]interface{}{
		"host":          "omada.local",
		"client_id":     "cid-1",
		"client_secret": "pw",
	})
	if !isErr || !strings.Contains(text, "omada acls request failed") {
		t.Errorf("got (%q, %v)", text, isErr)
	}
}

func TestDispatchOmadaListClients_Success(t *testing.T) {
	stub := &stubOmadaSvc{clients: []service.OmadaClient{
		{MAC: "aa:bb:cc:dd:ee:ff", IP: "10.0.10.5", Name: "nas", NetworkName: "Trusted", Type: "wired"},
	}}
	text, isErr := serverWithOmadaStub(stub).DispatchToolForTest(context.Background(), "omada_list_clients", map[string]interface{}{
		"host":          "omada.local",
		"client_id":     "cid-1",
		"client_secret": "pw",
	})
	if isErr {
		t.Fatalf("unexpected error: %s", text)
	}
	if !strings.Contains(text, `"name": "nas"`) || !strings.Contains(text, `"network_name": "Trusted"`) {
		t.Errorf("expected client JSON, got: %s", text)
	}
}

func TestDispatchOmadaListClients_ServiceError(t *testing.T) {
	stub := &stubOmadaSvc{err: errors.New("getting clients")}
	text, isErr := serverWithOmadaStub(stub).DispatchToolForTest(context.Background(), "omada_list_clients", map[string]interface{}{
		"host":          "omada.local",
		"client_id":     "cid-1",
		"client_secret": "pw",
	})
	if !isErr || !strings.Contains(text, "omada clients request failed") {
		t.Errorf("got (%q, %v)", text, isErr)
	}
}

func TestDispatchOmadaInventory_Success(t *testing.T) {
	stub := &stubOmadaSvc{inventory: &service.OmadaInventory{
		Site:               "HQ",
		ControllerVersion:  "6.4.5.1",
		ControllerCategory: "advanced",
		NetworkGateways:    map[string]string{"trusted": "GW-CORE"},
		ClientCount:        7,
		Warnings:           []string{"clients unavailable: timeout"},
	}}
	server := serverWithOmadaStub(stub)
	text, isErr := server.DispatchToolForTest(context.Background(), "omada_inventory", map[string]interface{}{
		"host":          "omada.local",
		"client_id":     "cid-1",
		"client_secret": "pw",
		"site":          "HQ",
	})
	if isErr {
		t.Fatalf("unexpected error: %s", text)
	}
	for _, want := range []string{
		`"site": "HQ"`,
		`"controller_version": "6.4.5.1"`,
		`"controller_category": "advanced"`,
		`"trusted": "GW-CORE"`,
		`"client_count": 7`,
		`"clients unavailable: timeout"`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("expected %s in output, got: %s", want, text)
		}
	}
	if stub.calls != 1 || stub.lastOpts.Site != "HQ" {
		t.Errorf("calls = %d, site = %q", stub.calls, stub.lastOpts.Site)
	}
	if strings.Contains(text, "pw") {
		t.Error("tool output must not echo the client secret")
	}
}

func TestDispatchOmadaInventory_MissingCredentials(t *testing.T) {
	hermeticCreds(t)
	text, isErr := newTestServer().DispatchToolForTest(context.Background(), "omada_inventory", map[string]interface{}{
		"host": "omada.local",
	})
	if !isErr || !strings.Contains(text, "client_id and client_secret parameters are required") {
		t.Errorf("got (%q, %v)", text, isErr)
	}
}

func TestDispatchOmadaInventory_ServiceError(t *testing.T) {
	stub := &stubOmadaSvc{err: errors.New("controller unreachable")}
	text, isErr := serverWithOmadaStub(stub).DispatchToolForTest(context.Background(), "omada_inventory", map[string]interface{}{
		"host":          "omada.local",
		"client_id":     "cid-1",
		"client_secret": "pw",
	})
	if !isErr || !strings.Contains(text, "omada inventory request failed") {
		t.Errorf("got (%q, %v)", text, isErr)
	}
}

func TestDispatchOmadaImport_MissingParams(t *testing.T) {
	hermeticCreds(t)
	server := newTestServer()
	if text, isErr := server.DispatchToolForTest(context.Background(), "omada_import", map[string]interface{}{}); !isErr || !strings.Contains(text, "host parameter is required") {
		t.Errorf("missing host: (%q, %v)", text, isErr)
	}
	if text, isErr := server.DispatchToolForTest(context.Background(), "omada_import", map[string]interface{}{"host": "omada.local"}); !isErr || !strings.Contains(text, "client_id and client_secret parameters are required") {
		t.Errorf("missing creds: (%q, %v)", text, isErr)
	}
}

func TestDispatchOmadaImport_Success(t *testing.T) {
	stub := &stubOmadaSvc{imp: &service.OmadaImport{
		Site: "HQ", ControllerVersion: "6.4.5.1", NetworkCount: 2, ACLRuleCount: 1, ClientCount: 1,
		Warnings: []string{"note"},
	}}
	text, isErr := serverWithOmadaStub(stub).DispatchToolForTest(context.Background(), "omada_import", map[string]interface{}{
		"host":          "omada.local",
		"client_id":     "cid-1",
		"client_secret": "pw",
		"site":          "HQ",
	})
	if isErr {
		t.Fatalf("unexpected error: %s", text)
	}
	if !strings.Contains(text, `"network_count": 2`) || !strings.Contains(text, `"controller_version": "6.4.5.1"`) || !strings.Contains(text, `"warnings"`) {
		t.Errorf("expected import JSON, got: %s", text)
	}
	if stub.lastOpts.Site != "HQ" {
		t.Errorf("options = %+v", stub.lastOpts)
	}
	if strings.Contains(text, "pw") {
		t.Error("tool output must not echo the client secret")
	}
}

func TestDispatchOmadaImport_ServiceError(t *testing.T) {
	stub := &stubOmadaSvc{err: errors.New("import failed")}
	text, isErr := serverWithOmadaStub(stub).DispatchToolForTest(context.Background(), "omada_import", map[string]interface{}{
		"host":          "omada.local",
		"client_id":     "cid-1",
		"client_secret": "pw",
	})
	if !isErr || !strings.Contains(text, "omada import request failed") {
		t.Errorf("got (%q, %v)", text, isErr)
	}
}

func TestDispatchOmadaPlan_MissingParams(t *testing.T) {
	hermeticCreds(t)
	server := newTestServer()
	if text, isErr := server.DispatchToolForTest(context.Background(), "omada_plan", map[string]interface{}{}); !isErr || !strings.Contains(text, "host parameter is required") {
		t.Errorf("missing host: (%q, %v)", text, isErr)
	}
	if text, isErr := server.DispatchToolForTest(context.Background(), "omada_plan", map[string]interface{}{"host": "omada.local"}); !isErr || !strings.Contains(text, "client_id and client_secret parameters are required") {
		t.Errorf("missing creds: (%q, %v)", text, isErr)
	}
	if text, isErr := server.DispatchToolForTest(context.Background(), "omada_plan", map[string]interface{}{
		"host": "omada.local", "client_id": "cid-1", "client_secret": "pw",
	}); !isErr || !strings.Contains(text, "spec parameter is required") {
		t.Errorf("missing spec: (%q, %v)", text, isErr)
	}
}

func TestDispatchOmadaPlan_Success(t *testing.T) {
	stub := &stubOmadaSvc{plan: &service.OmadaPlan{
		Site: "HQ", ProposedSite: "HQ", CurrentRules: 3, ProposedRules: 4,
		ToAdd: []service.OmadaPolicyDiff{{From: "guest", To: "trusted", Action: "deny"}},
	}}
	text, isErr := serverWithOmadaStub(stub).DispatchToolForTest(context.Background(), "omada_plan", map[string]interface{}{
		"host":          "omada.local",
		"client_id":     "cid-1",
		"client_secret": "pw",
		"site":          "HQ",
		"spec":          "version: 1\nsite: HQ\npolicies: []\n",
	})
	if isErr {
		t.Fatalf("unexpected error: %s", text)
	}
	if !strings.Contains(text, `"current_rules": 3`) || !strings.Contains(text, `"to_add"`) || !strings.Contains(text, `"from": "guest"`) {
		t.Errorf("expected plan JSON, got: %s", text)
	}
	if stub.lastOpts.Site != "HQ" {
		t.Errorf("options = %+v", stub.lastOpts)
	}
	if strings.Contains(text, "pw") {
		t.Error("tool output must not echo the client secret")
	}
}

func TestDispatchOmadaPlan_ServiceError(t *testing.T) {
	stub := &stubOmadaSvc{err: errors.New("plan failed")}
	text, isErr := serverWithOmadaStub(stub).DispatchToolForTest(context.Background(), "omada_plan", map[string]interface{}{
		"host":          "omada.local",
		"client_id":     "cid-1",
		"client_secret": "pw",
		"spec":          "version: 1\nsite: HQ\npolicies: []\n",
	})
	if !isErr || !strings.Contains(text, "omada plan request failed") {
		t.Errorf("got (%q, %v)", text, isErr)
	}
	if strings.Contains(text, "pw") {
		t.Error("error output must not echo the client secret")
	}
}

func TestDispatchOmadaApplyACL_MissingParams(t *testing.T) {
	hermeticCreds(t)
	server := newTestServer()
	if text, isErr := server.DispatchToolForTest(context.Background(), "omada_apply_acl", map[string]interface{}{}); !isErr || !strings.Contains(text, "host parameter is required") {
		t.Errorf("missing host: (%q, %v)", text, isErr)
	}
	if text, isErr := server.DispatchToolForTest(context.Background(), "omada_apply_acl", map[string]interface{}{"host": "omada.local"}); !isErr || !strings.Contains(text, "client_id and client_secret parameters are required") {
		t.Errorf("missing creds: (%q, %v)", text, isErr)
	}
	base := map[string]interface{}{"host": "omada.local", "client_id": "cid-1", "client_secret": "pw"}
	if text, isErr := server.DispatchToolForTest(context.Background(), "omada_apply_acl", base); !isErr || !strings.Contains(text, "from parameter is required") {
		t.Errorf("missing from: (%q, %v)", text, isErr)
	}
	if text, isErr := server.DispatchToolForTest(context.Background(), "omada_apply_acl", map[string]interface{}{
		"host": "omada.local", "client_id": "cid-1", "client_secret": "pw", "from": "iot",
	}); !isErr || !strings.Contains(text, "to parameter is required") {
		t.Errorf("missing to: (%q, %v)", text, isErr)
	}
	if text, isErr := server.DispatchToolForTest(context.Background(), "omada_apply_acl", map[string]interface{}{
		"host": "omada.local", "client_id": "cid-1", "client_secret": "pw", "from": "iot", "to": "trusted",
	}); !isErr || !strings.Contains(text, "action parameter is required") {
		t.Errorf("missing action: (%q, %v)", text, isErr)
	}
}

func TestDispatchOmadaApplyACL_Success(t *testing.T) {
	stub := &stubOmadaSvc{apply: &service.OmadaACLApplyResult{
		DryRun: true, Outcome: "created", RuleID: "a9",
		FromCIDRs: []string{"10.0.20.0/24"}, ToCIDRs: []string{"10.0.10.0/24"},
		Before: "[]", After: "[]",
	}}
	text, isErr := serverWithOmadaStub(stub).DispatchToolForTest(context.Background(), "omada_apply_acl", map[string]interface{}{
		"host": "omada.local", "client_id": "cid-1", "client_secret": "pw", "site": "HQ",
		"from": "iot", "to": "trusted", "action": "deny",
	})
	if isErr {
		t.Fatalf("unexpected error: %s", text)
	}
	if !strings.Contains(text, `"dry_run": true`) || !strings.Contains(text, `"outcome": "created"`) || !strings.Contains(text, `"rule_id": "a9"`) {
		t.Errorf("expected apply JSON, got: %s", text)
	}
	if !stub.lastApplyReq.DryRun {
		t.Error("dry_run must default to true when the argument is absent")
	}
	if !sliceEq(stub.lastApplyReq.From, []string{"iot"}) || !sliceEq(stub.lastApplyReq.To, []string{"trusted"}) || stub.lastApplyReq.Action != "deny" {
		t.Errorf("apply request = %+v", stub.lastApplyReq)
	}
	if strings.Contains(text, "pw") {
		t.Error("tool output must not echo the client secret")
	}
}

func TestDispatchOmadaApplyACL_ExplicitApply(t *testing.T) {
	stub := &stubOmadaSvc{apply: &service.OmadaACLApplyResult{
		Outcome: "created", RuleID: "a9", FromCIDRs: []string{"10.0.20.0/24"}, ToCIDRs: []string{"10.0.10.0/24"},
		Before: "[]", After: "[{\"id\":\"a9\"}]",
		PostAudit: &service.OmadaPostAudit{Status: "pass", Summary: "isolation confirmed",
			Findings: []models.CheckResult{{CheckType: "isolation", Status: models.StatusPass, Summary: "isolation confirmed"}}},
	}}
	text, isErr := serverWithOmadaStub(stub).DispatchToolForTest(context.Background(), "omada_apply_acl", map[string]interface{}{
		"host": "omada.local", "client_id": "cid-1", "client_secret": "pw",
		"from": "iot", "to": "trusted", "action": "deny", "dry_run": false, "post_audit": false,
	})
	if isErr {
		t.Fatalf("unexpected error: %s", text)
	}
	if stub.lastApplyReq.DryRun {
		t.Error("dry_run must be false when explicitly set")
	}
	if stub.lastApplyReq.PostAudit {
		t.Error("post_audit must be false when explicitly set")
	}
	if !strings.Contains(text, `"outcome": "created"`) {
		t.Errorf("expected apply JSON, got: %s", text)
	}
}

func TestDispatchOmadaApplyACL_ScopeProtocolsAndList(t *testing.T) {
	stub := &stubOmadaSvc{apply: &service.OmadaACLApplyResult{
		Outcome: "created", RuleID: "a9", Scope: "gateway",
		FromCIDRs: []string{"10.0.20.0/24"}, ToCIDRs: []string{"10.0.10.0/24", "10.0.30.0/24"},
		Before: "[]", After: "[{\"id\":\"a9\"}]",
	}}
	text, isErr := serverWithOmadaStub(stub).DispatchToolForTest(context.Background(), "omada_apply_acl", map[string]interface{}{
		"host": "omada.local", "client_id": "cid-1", "client_secret": "pw",
		"from": "iot", "to": "trusted, guest", "action": "deny",
		"scope": "gateway", "protocols": "6, 17", "dry_run": true,
	})
	if isErr {
		t.Fatalf("unexpected error: %s", text)
	}
	if !sliceEq(stub.lastApplyReq.To, []string{"trusted", "guest"}) {
		t.Errorf("to = %v, want comma list split and trimmed", stub.lastApplyReq.To)
	}
	if stub.lastApplyReq.Scope != "gateway" {
		t.Errorf("scope = %q, want gateway", stub.lastApplyReq.Scope)
	}
	if !sliceEqInt(stub.lastApplyReq.Protocols, []int{6, 17}) {
		t.Errorf("protocols = %v, want [6 17]", stub.lastApplyReq.Protocols)
	}
}

func TestDispatchOmadaApplyACL_InvalidProtocols(t *testing.T) {
	stub := &stubOmadaSvc{}
	text, isErr := serverWithOmadaStub(stub).DispatchToolForTest(context.Background(), "omada_apply_acl", map[string]interface{}{
		"host": "omada.local", "client_id": "cid-1", "client_secret": "pw",
		"from": "iot", "to": "trusted", "action": "deny", "protocols": "6, tcp",
	})
	if !isErr || !strings.Contains(text, "protocols") {
		t.Errorf("got (%q, %v), want protocols parse error", text, isErr)
	}
	if stub.calls != 0 {
		t.Error("service must not be called for a malformed request")
	}
}

func TestDispatchOmadaApplyACL_ServiceError(t *testing.T) {
	stub := &stubOmadaSvc{err: errors.New("apply failed")}
	text, isErr := serverWithOmadaStub(stub).DispatchToolForTest(context.Background(), "omada_apply_acl", map[string]interface{}{
		"host": "omada.local", "client_id": "cid-1", "client_secret": "pw",
		"from": "iot", "to": "trusted", "action": "deny",
	})
	if !isErr || !strings.Contains(text, "omada apply request failed") {
		t.Errorf("got (%q, %v)", text, isErr)
	}
	if strings.Contains(text, "pw") {
		t.Error("error output must not echo the client secret")
	}
}

func TestDispatchOpnsense_MissingParams(t *testing.T) {
	hermeticCreds(t)
	server := newTestServer()
	for _, tool := range []string{"opnsense_get_info", "opnsense_list_interfaces", "opnsense_list_firewall_rules", "opnsense_list_clients"} {
		if text, isErr := server.DispatchToolForTest(context.Background(), tool, map[string]interface{}{}); !isErr || !strings.Contains(text, "host parameter is required") {
			t.Errorf("%s missing host: (%q, %v)", tool, text, isErr)
		}
		if text, isErr := server.DispatchToolForTest(context.Background(), tool, map[string]interface{}{"host": "fw.local"}); !isErr || !strings.Contains(text, "api_key and api_secret parameters are required") {
			t.Errorf("%s missing creds: (%q, %v)", tool, text, isErr)
		}
	}
}

func TestDispatchOpnsenseGetInfo(t *testing.T) {
	stub := &stubOpnsenseSvc{info: &service.OpnsenseInfo{
		Provider: "opnsense", Version: "24.7.11", Product: "OPNsense", Arch: "amd64",
	}}
	text, isErr := serverWithOpnsenseStub(stub).DispatchToolForTest(context.Background(), "opnsense_get_info", map[string]interface{}{
		"host": "fw.local", "api_key": "key1", "api_secret": "secret1",
	})
	if isErr {
		t.Fatalf("unexpected error: %s", text)
	}
	if !strings.Contains(text, `"version": "24.7.11"`) {
		t.Errorf("expected info JSON, got: %s", text)
	}
	if stub.lastOpts.Host != "fw.local" {
		t.Errorf("options = %+v", stub.lastOpts)
	}
	if strings.Contains(text, "secret1") {
		t.Error("tool output must not echo the API secret")
	}
}

func TestDispatchOpnsenseListInterfaces(t *testing.T) {
	stub := &stubOpnsenseSvc{interfaces: []service.OpnsenseInterface{
		{Name: "lan", IP: "10.0.10.1", Subnet: 24, Gateway: "10.0.10.1"},
	}}
	text, isErr := serverWithOpnsenseStub(stub).DispatchToolForTest(context.Background(), "opnsense_list_interfaces", map[string]interface{}{
		"host": "fw.local", "api_key": "key1", "api_secret": "secret1",
	})
	if isErr {
		t.Fatalf("unexpected error: %s", text)
	}
	if !strings.Contains(text, `"name": "lan"`) || !strings.Contains(text, `"subnet": 24`) {
		t.Errorf("expected interfaces JSON, got: %s", text)
	}
}

func TestDispatchOpnsenseListFirewallRules(t *testing.T) {
	stub := &stubOpnsenseSvc{rules: []service.OpnsenseFirewallRule{
		{UUID: "u1", Action: "block", Source: "10.0.20.0/24", Destination: "10.0.10.0/24"},
	}}
	text, isErr := serverWithOpnsenseStub(stub).DispatchToolForTest(context.Background(), "opnsense_list_firewall_rules", map[string]interface{}{
		"host": "fw.local", "api_key": "key1", "api_secret": "secret1",
	})
	if isErr {
		t.Fatalf("unexpected error: %s", text)
	}
	if !strings.Contains(text, `"action": "block"`) || !strings.Contains(text, `"source": "10.0.20.0/24"`) {
		t.Errorf("expected rules JSON, got: %s", text)
	}
}

func TestDispatchOpnsenseGetFirewallRule(t *testing.T) {
	stub := &stubOpnsenseSvc{rules: []service.OpnsenseFirewallRule{
		{UUID: "u1", Action: "block", DestPort: "53", Direction: "in", IPProtocol: "inet"},
	}}
	text, isErr := serverWithOpnsenseStub(stub).DispatchToolForTest(context.Background(), "opnsense_get_firewall_rule", map[string]interface{}{
		"host": "fw.local", "api_key": "key1", "api_secret": "secret1", "uuid": "u1",
	})
	if isErr || !strings.Contains(text, `"uuid": "u1"`) || !strings.Contains(text, `"destination_port": "53"`) {
		t.Fatalf("get rule = (%q, %v)", text, isErr)
	}
	if text, isErr := serverWithOpnsenseStub(stub).DispatchToolForTest(context.Background(), "opnsense_get_firewall_rule", map[string]interface{}{
		"host": "fw.local", "api_key": "key1", "api_secret": "secret1",
	}); !isErr || !strings.Contains(text, "uuid parameter is required") {
		t.Errorf("missing uuid = (%q, %v)", text, isErr)
	}
	errStub := &stubOpnsenseSvc{err: errors.New("boom")}
	if text, isErr := serverWithOpnsenseStub(errStub).DispatchToolForTest(context.Background(), "opnsense_get_firewall_rule", map[string]interface{}{
		"host": "fw.local", "api_key": "key1", "api_secret": "secret1", "uuid": "u1",
	}); !isErr || !strings.Contains(text, "firewall rule request failed") {
		t.Errorf("get err = (%q, %v)", text, isErr)
	}
}

func TestDispatchOpnsenseListClients(t *testing.T) {
	stub := &stubOpnsenseSvc{clients: []service.OpnsenseClient{
		{MAC: "aa:bb:cc:dd:ee:ff", IP: "10.0.10.5", Hostname: "nas"},
	}}
	s := serverWithOpnsenseStub(stub)
	args := map[string]interface{}{
		"host": "fw.local", "api_key": "key1", "api_secret": "secret1",
	}
	text, isErr := s.DispatchToolForTest(context.Background(), "opnsense_list_clients", args)
	if isErr {
		t.Fatalf("unexpected error: %s", text)
	}
	if strings.Contains(text, `"hostname"`) || !strings.Contains(text, `"ip": "10.0.10.5"`) {
		t.Fatalf("default clients JSON = %s", text)
	}
	args["include_hostnames"] = true
	text, isErr = s.DispatchToolForTest(context.Background(), "opnsense_list_clients", args)
	if isErr || !strings.Contains(text, `"hostname": "nas"`) {
		t.Errorf("expected clients JSON, got: %s", text)
	}
}

func TestDispatchOpnsenseListServicesAndGateways(t *testing.T) {
	stub := &stubOpnsenseSvc{
		services: []service.OpnsenseServiceStatus{{Name: "dnsmasq", Running: true}},
		gateways: []service.OpnsenseGatewayStatus{{Name: "WAN_DHCP", Status: "none"}},
	}
	text, isErr := serverWithOpnsenseStub(stub).DispatchToolForTest(context.Background(), "opnsense_list_services", map[string]interface{}{
		"host": "fw.local", "api_key": "key1", "api_secret": "secret1",
	})
	if isErr || !strings.Contains(text, `"name": "dnsmasq"`) || !strings.Contains(text, `"running": true`) {
		t.Fatalf("services = (%q, %v)", text, isErr)
	}
	text, isErr = serverWithOpnsenseStub(stub).DispatchToolForTest(context.Background(), "opnsense_list_gateways", map[string]interface{}{
		"host": "fw.local", "api_key": "key1", "api_secret": "secret1",
	})
	if isErr || !strings.Contains(text, `"name": "WAN_DHCP"`) {
		t.Fatalf("gateways = (%q, %v)", text, isErr)
	}
	errStub := &stubOpnsenseSvc{err: errors.New("fetch failed")}
	text, isErr = serverWithOpnsenseStub(errStub).DispatchToolForTest(context.Background(), "opnsense_list_services", map[string]interface{}{
		"host": "fw.local", "api_key": "key1", "api_secret": "secret1",
	})
	if !isErr || !strings.Contains(text, "opnsense services request failed") {
		t.Errorf("services err = (%q, %v)", text, isErr)
	}
	text, isErr = serverWithOpnsenseStub(errStub).DispatchToolForTest(context.Background(), "opnsense_list_gateways", map[string]interface{}{
		"host": "fw.local", "api_key": "key1", "api_secret": "secret1",
	})
	if !isErr || !strings.Contains(text, "opnsense gateways request failed") {
		t.Errorf("gateways err = (%q, %v)", text, isErr)
	}
}

func TestDispatchOpnsenseReconReads(t *testing.T) {
	stub := &stubOpnsenseSvc{
		bridges:    []service.OpnsenseBridge{{UUID: "b1", Members: []string{"igb0"}}},
		ifSettings: []service.OpnsenseIfSetting{{Name: "lan", Enabled: true}},
		dnsmasq:    &service.OpnsenseDnsmasqSettings{Enabled: true},
		unbound:    &service.OpnsenseUnboundSettings{Enabled: true, Running: true, Hosts: []service.OpnsenseUnboundHostOverride{{Hostname: "nas", IP: "10.0.40.10"}}},
		pfStats:    &service.OpnsensePfStatistics{StateCount: 7},
		routes:     []service.OpnsenseKernelRoute{{Destination: "default"}},
	}
	args := map[string]interface{}{"host": "fw.local", "api_key": "key1", "api_secret": "secret1"}
	cases := []struct {
		tool string
		want string
	}{
		{"opnsense_list_bridges", `"uuid": "b1"`},
		{"opnsense_list_interface_settings", `"name": "lan"`},
		{"opnsense_get_dnsmasq_settings", `"enabled": true`},
		{"opnsense_get_unbound_settings", `"enabled": true`},
		{"opnsense_list_unbound_overrides", `"hostname": "nas"`},
		{"opnsense_get_unbound_status", `"running": true`},
		{"opnsense_get_pf_statistics", `"state_count": 7`},
		{"opnsense_list_kernel_routes", `"destination": "default"`},
	}
	for _, tc := range cases {
		text, isErr := serverWithOpnsenseStub(stub).DispatchToolForTest(context.Background(), tc.tool, args)
		if isErr || !strings.Contains(text, tc.want) {
			t.Errorf("%s = (%q, %v), want %q", tc.tool, text, isErr, tc.want)
		}
	}
	errStub := &stubOpnsenseSvc{err: errors.New("fetch failed")}
	text, isErr := serverWithOpnsenseStub(errStub).DispatchToolForTest(context.Background(), "opnsense_list_bridges", args)
	if !isErr || !strings.Contains(text, "opnsense bridges request failed") {
		t.Errorf("bridges err = (%q, %v)", text, isErr)
	}
}

func TestDispatchOpnsenseKea(t *testing.T) {
	stub := &stubOpnsenseSvc{}
	args := map[string]interface{}{"host": "fw.local", "api_key": "k", "api_secret": "s"}
	text, isErr := serverWithOpnsenseStub(stub).DispatchToolForTest(context.Background(), "opnsense_list_kea_subnets", args)
	if isErr || !strings.Contains(text, "10.0.10.0/24") {
		t.Fatalf("subnets = (%q, %v)", text, isErr)
	}
	text, isErr = serverWithOpnsenseStub(stub).DispatchToolForTest(context.Background(), "opnsense_list_kea_reservations", args)
	if isErr || !strings.Contains(text, "10.0.10.20") {
		t.Fatalf("resv = (%q, %v)", text, isErr)
	}
	errStub := &stubOpnsenseSvc{err: errors.New("boom")}
	if text, isErr := serverWithOpnsenseStub(errStub).DispatchToolForTest(context.Background(), "opnsense_list_kea_subnets", args); !isErr || !strings.Contains(text, "kea subnets") {
		t.Errorf("subnet err = (%q, %v)", text, isErr)
	}
	if text, isErr := serverWithOpnsenseStub(errStub).DispatchToolForTest(context.Background(), "opnsense_list_kea_reservations", args); !isErr || !strings.Contains(text, "kea reservations") {
		t.Errorf("resv err = (%q, %v)", text, isErr)
	}
}

func TestDispatchOpnsenseWireGuard(t *testing.T) {
	stub := &stubOpnsenseSvc{}
	args := map[string]interface{}{"host": "fw.local", "api_key": "k", "api_secret": "s"}
	text, isErr := serverWithOpnsenseStub(stub).DispatchToolForTest(context.Background(), "opnsense_list_wireguard_servers", args)
	if isErr || !strings.Contains(text, "home-wg") {
		t.Fatalf("servers = (%q, %v)", text, isErr)
	}
	text, isErr = serverWithOpnsenseStub(stub).DispatchToolForTest(context.Background(), "opnsense_list_wireguard_clients", args)
	if isErr || !strings.Contains(text, "pub1") {
		t.Fatalf("clients = (%q, %v)", text, isErr)
	}
	text, isErr = serverWithOpnsenseStub(stub).DispatchToolForTest(context.Background(), "opnsense_get_wireguard_status", args)
	if isErr || !strings.Contains(text, `"running": true`) {
		t.Fatalf("status = (%q, %v)", text, isErr)
	}
	errStub := &stubOpnsenseSvc{err: errors.New("boom")}
	if text, isErr := serverWithOpnsenseStub(errStub).DispatchToolForTest(context.Background(), "opnsense_list_wireguard_servers", args); !isErr || !strings.Contains(text, "wireguard servers") {
		t.Errorf("server err = (%q, %v)", text, isErr)
	}
}

func TestDispatchOpnsenseInventory(t *testing.T) {
	t.Setenv("NYX_MCP_ALLOW_FIREWALL_DETAILS", "")
	stub := &stubOpnsenseSvc{inventory: &service.OpnsenseInventory{
		Host:              "fw.local",
		ControllerVersion: "24.7.11_2",
		Arch:              "amd64",
		NetworkGateways:   map[string]string{"lan": "10.0.10.1"},
		FirewallRuleCount: 3,
		FirewallRulesOK:   true,
		ClientCount:       2,
	}}
	text, isErr := serverWithOpnsenseStub(stub).DispatchToolForTest(context.Background(), "opnsense_inventory", map[string]interface{}{
		"host": "fw.local", "api_key": "key1", "api_secret": "secret1",
	})
	if isErr {
		t.Fatalf("unexpected error: %s", text)
	}
	if !strings.Contains(text, `"controller_version": "24.7.11_2"`) ||
		!strings.Contains(text, `"client_count": 2`) ||
		!strings.Contains(text, `"firewall_rule_count": 3`) ||
		!strings.Contains(text, `"untrusted_data": true`) ||
		!strings.Contains(text, `"network_gateways"`) {
		t.Errorf("expected inventory JSON, got: %s", text)
	}
	if strings.Contains(text, "secret1") {
		t.Error("tool output must not echo the API secret")
	}
	if stub.lastOpts.IncludeFirewallDetails {
		t.Fatal("MCP inventory included private details by default")
	}
	args := map[string]interface{}{"host": "fw.local", "api_key": "key1", "api_secret": "secret1", "include_firewall_details": true}
	text, isErr = serverWithOpnsenseStub(stub).DispatchToolForTest(context.Background(), "opnsense_inventory", args)
	if !isErr || !strings.Contains(text, "operator opt-in") || stub.lastOpts.IncludeFirewallDetails {
		t.Fatalf("inventory bypassed operator gate: %s", text)
	}
	t.Setenv("NYX_MCP_ALLOW_FIREWALL_DETAILS", "true")
	text, isErr = serverWithOpnsenseStub(stub).DispatchToolForTest(context.Background(), "opnsense_inventory", args)
	if isErr {
		t.Fatalf("unexpected opt-in error: %s", text)
	}

	if !strings.Contains(text, `"untrusted_data": true`) {
		t.Errorf("missing inventory trust marker: %s", text)
	}
	if !stub.lastOpts.IncludeFirewallDetails {
		t.Fatal("MCP inventory did not forward the explicit opt-in")
	}

}

func TestDispatchOpnsense_ServiceError(t *testing.T) {
	stub := &stubOpnsenseSvc{err: errors.New("fetch failed")}
	text, isErr := serverWithOpnsenseStub(stub).DispatchToolForTest(context.Background(), "opnsense_list_interfaces", map[string]interface{}{
		"host": "fw.local", "api_key": "key1", "api_secret": "secret1",
	})
	if !isErr || !strings.Contains(text, "opnsense interfaces request failed") {
		t.Errorf("got (%q, %v)", text, isErr)
	}
	if strings.Contains(text, "secret1") {
		t.Error("error output must not echo the API secret")
	}
}

// TestOpnsenseNatRequestFromArgs — argument validation and mapping for the
// opnsense_plan_nat / opnsense_apply_nat tools.
func TestOpnsenseNatRequestFromArgs(t *testing.T) {
	cases := []struct {
		name    string
		args    map[string]interface{}
		wantErr string
	}{
		{"missing operation", map[string]interface{}{"host": "fw.local"}, "operation parameter is required"},
		{"update missing rule_uuid", map[string]interface{}{"operation": "port_forward", "action": "update"}, "rule_uuid is required"},
		{"delete missing rule_uuid", map[string]interface{}{"operation": "one_to_one", "action": "delete"}, "rule_uuid is required"},
		{"toggle missing rule_uuid", map[string]interface{}{"operation": "source_nat", "action": "toggle"}, "rule_uuid is required"},
		{"default action is create", map[string]interface{}{"operation": "port_forward"}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, msg := opnsenseNatRequestFromArgs(tc.args)
			if tc.wantErr == "" {
				if msg != "" {
					t.Fatalf("msg = %q, want none", msg)
				}
				return
			}
			if !strings.Contains(msg, tc.wantErr) {
				t.Fatalf("msg = %q, want containing %q", msg, tc.wantErr)
			}
			_ = req
		})
	}

	// Full argument mapping: every spec field lands on the service request.
	req, msg := opnsenseNatRequestFromArgs(map[string]interface{}{
		"operation":        "port_forward",
		"action":           "update",
		"rule_uuid":        "u-1",
		"interfaces":       "lan,wan",
		"protocol":         "tcp",
		"source":           "10.0.40.0/24",
		"destination":      "10.0.40.10",
		"port":             "443",
		"local_port":       "8443",
		"target":           "10.0.40.20",
		"type":             "binat",
		"label":            "web",
		"toggle_disable":   true,
		"allow_double_nat": true,
		"dry_run":          false,
	})
	if msg != "" {
		t.Fatalf("msg = %q, want none", msg)
	}
	if req.Operation != "port_forward" || req.Action != "update" || req.RuleUUID != "u-1" {
		t.Errorf("req = %+v", req)
	}
	if len(req.Spec.Interfaces) != 2 || req.Spec.Interfaces[0] != "lan" || req.Spec.Interfaces[1] != "wan" {
		t.Errorf("interfaces = %v, want [lan wan]", req.Spec.Interfaces)
	}
	if req.Spec.Protocol != "tcp" || req.Spec.Source != "10.0.40.0/24" || req.Spec.Destination != "10.0.40.10" ||
		req.Spec.Port != "443" || req.Spec.LocalPort != "8443" || req.Spec.Target != "10.0.40.20" ||
		req.Spec.Type != "binat" || req.Spec.Label != "web" {
		t.Errorf("spec = %+v", req.Spec)
	}
	if !req.ToggleDisable || !req.AllowDoubleNat || req.DryRun {
		t.Errorf("flags = %v/%v/%v, want true/true/false", req.ToggleDisable, req.AllowDoubleNat, req.DryRun)
	}

	// dry_run defaults to true (the MCP-layer dry-run lock).
	req, _ = opnsenseNatRequestFromArgs(map[string]interface{}{"operation": "port_forward"})
	if !req.DryRun {
		t.Error("dry_run must default to true at the MCP layer")
	}
}

func TestDispatchOpnsensePlanNat(t *testing.T) {
	hermeticCreds(t)
	stub := &stubOpnsenseSvc{
		planResult: &providers.NatPlan{
			Provider:  "opnsense",
			DryRun:    true,
			Outcome:   "would_create",
			Endpoints: []string{"/firewall/d_nat/add_rule"},
			Before:    "[]",
		},
	}
	text, isErr := serverWithOpnsenseStub(stub).DispatchToolForTest(context.Background(), "opnsense_plan_nat", map[string]interface{}{
		"host": "fw.local", "api_key": "key1", "api_secret": "secret1",
		"operation": "port_forward",
	})
	if isErr {
		t.Fatalf("unexpected error: %s", text)
	}
	if !strings.Contains(text, `"outcome": "would_create"`) || !strings.Contains(text, `"dry_run": true`) {
		t.Errorf("plan JSON = %s", text)
	}
	if strings.Contains(text, "secret1") {
		t.Error("tool output must not echo the API secret")
	}
}

func TestDispatchOpnsenseApplyNat(t *testing.T) {
	hermeticCreds(t)
	stub := &stubOpnsenseSvc{
		applyResult: &providers.NatApplyResult{
			Provider:  "opnsense",
			Outcome:   "created",
			RuleUUID:  "new-1",
			Endpoints: []string{"/firewall/d_nat/add_rule"},
		},
	}
	text, isErr := serverWithOpnsenseStub(stub).DispatchToolForTest(context.Background(), "opnsense_apply_nat", map[string]interface{}{
		"host": "fw.local", "api_key": "key1", "api_secret": "secret1",
		"operation":   "port_forward",
		"interfaces":  "lan",
		"destination": "10.0.40.10",
		"port":        "443",
		"target":      "10.0.40.20",
		"dry_run":     false,
	})
	if isErr {
		t.Fatalf("unexpected error: %s", text)
	}
	if !strings.Contains(text, `"outcome": "created"`) || !strings.Contains(text, `"rule_uuid": "new-1"`) {
		t.Errorf("apply JSON = %s", text)
	}
	// The mapped request carries the spec fields and the explicit dry_run.
	got := stub.lastApplyReq
	if got.Spec.Destination != "10.0.40.10" || got.Spec.Port != "443" || got.Spec.Target != "10.0.40.20" {
		t.Errorf("mapped spec = %+v", got.Spec)
	}
	if got.DryRun {
		t.Error("dry_run = true, want false (explicit false must not be flipped)")
	}
	if strings.Contains(text, "secret1") {
		t.Error("tool output must not echo the API secret")
	}
}

func TestDispatchOpnsenseNat_Errors(t *testing.T) {
	hermeticCreds(t)

	// Argument validation errors surface before any service call.
	stub := &stubOpnsenseSvc{}
	text, isErr := serverWithOpnsenseStub(stub).DispatchToolForTest(context.Background(), "opnsense_plan_nat", map[string]interface{}{
		"host": "fw.local", "api_key": "key1", "api_secret": "secret1",
	})
	if !isErr || !strings.Contains(text, "operation parameter is required") {
		t.Errorf("plan args: got (%q, %v)", text, isErr)
	}
	text, isErr = serverWithOpnsenseStub(stub).DispatchToolForTest(context.Background(), "opnsense_apply_nat", map[string]interface{}{
		"host": "fw.local", "api_key": "key1", "api_secret": "secret1",
		"operation": "port_forward",
		"action":    "update",
	})
	if !isErr || !strings.Contains(text, "rule_uuid is required for action") {
		t.Errorf("apply args: got (%q, %v)", text, isErr)
	}

	// Service errors wrap the tool name, not the credentials.
	stubErr := &stubOpnsenseSvc{err: errors.New("controller down")}
	for _, tool := range []string{"opnsense_plan_nat", "opnsense_apply_nat"} {
		t.Run(tool, func(t *testing.T) {
			text, isErr := serverWithOpnsenseStub(stubErr).DispatchToolForTest(context.Background(), tool, map[string]interface{}{
				"host": "fw.local", "api_key": "key1", "api_secret": "secret1",
				"operation": "port_forward",
			})
			if !isErr || !strings.Contains(text, "request failed") || !strings.Contains(text, "controller down") {
				t.Errorf("got (%q, %v), want service error", text, isErr)
			}
			if strings.Contains(text, "secret1") {
				t.Error("error output must not echo the API secret")
			}
		})
	}
}

func nonEmptyLines(s string) []string {
	var lines []string
	for _, l := range strings.Split(s, "\n") {
		if l != "" {
			lines = append(lines, l)
		}
	}
	return lines
}

// failingReader returns an error on the first read to exercise scanner error propagation.
type failingReader struct{}

func (f *failingReader) Read([]byte) (int, error) {
	return 0, os.ErrClosed
}

// errBackend fails all route/interface/health lookups so dispatch error branches run hermetically.
type errBackend struct {
	backends.Backend
}

func (e errBackend) Ping(ctx context.Context, target string, source *system.PingSource) (*system.PingResult, error) {
	return nil, errors.New("ping unavailable")
}

func (e errBackend) GetRouteToTarget(ctx context.Context, target string) (*system.Route, error) {
	return nil, errors.New("route unavailable")
}

func (e errBackend) GetInterfaces(ctx context.Context) ([]system.Interface, error) {
	return nil, errors.New("no interfaces")
}

func (e errBackend) CheckVPNInterface(ctx context.Context, device string) (bool, error) {
	return false, errors.New("vpn unavailable")
}

// dummyProvider satisfies the Provider interface for registry tests.
type dummyProvider struct{}

func (d *dummyProvider) Name() string           { return "dummy" }
func (d *dummyProvider) Capabilities() []string { return []string{"info"} }
func (d *dummyProvider) Info(context.Context, providers.ImportOptions) (*providers.ProviderInfo, error) {
	return nil, errors.New("unused")
}
func (d *dummyProvider) ImportSpec(context.Context, providers.ImportOptions) (*providers.ImportResult, error) {
	return nil, errors.New("unused")
}
func (d *dummyProvider) Check(context.Context, providers.ImportOptions) (*providers.AuditResult, error) {
	return nil, errors.New("unused")
}
func (d *dummyProvider) CheckACL(ctx context.Context, req providers.ACLCheckRequest, opts providers.ImportOptions) (*models.CheckResult, error) {
	return nil, errors.New("unused")
}
func (d *dummyProvider) Spec() *intent.Spec { return nil }

// blockingOmadaSvc blocks until the context is cancelled, simulating a hung
// backend that observes cancellation but takes longer than the tool timeout.
type blockingOmadaSvc struct {
	stubOmadaSvc
	started chan struct{}
}

func (b *blockingOmadaSvc) Info(ctx context.Context, _ service.OmadaOptions) (*service.OmadaInfo, error) {
	close(b.started)
	<-ctx.Done()
	return nil, ctx.Err()
}

// stubOmadaSvc is a hermetic stand-in for the Omada observation surface.
type stubOmadaSvc struct {
	info               *service.OmadaInfo
	networks           []service.OmadaNetwork
	acls               []service.OmadaACLRule
	clients            []service.OmadaClient
	inventory          *service.OmadaInventory
	imp                *service.OmadaImport
	plan               *service.OmadaPlan
	apply              *service.OmadaACLApplyResult
	portFwd            []service.OmadaPortForwarding
	oneToOne           []service.OmadaOneToOneNAT
	alg                *service.OmadaALGSettings
	firewall           *service.OmadaFirewallSettings
	natFacts           *service.OmadaNatFacts
	uplink             []service.OmadaUplinkInfo
	switchPorts        []service.OmadaSwitchPort
	profiles           []service.OmadaLanProfile
	portPlan           *service.OmadaPortPlan
	portApply          *service.OmadaPortProfileApplyResult
	err                error
	lastOpts           service.OmadaOptions
	lastApplyReq       service.OmadaACLApplyRequest
	lastMACs           []string
	lastPortReq        service.OmadaPortProfileRequest
	lastDryRun         bool
	calls              int
	dhcpUsers          []service.OmadaGatewayDHCPUser
	lastGWMAC          string
	topoNodes          []service.OmadaClientTopologyNode
	lastClientMAC      string
	lastReservationReq service.OmadaClientReservationRequest
	dhcpPath           *service.OmadaDHCPPathReport
	lastPathReq        service.OmadaDHCPPathRequest
	dhcpInfo           *service.OmadaDHCPServerInfo
	snoopStatus        *service.OmadaDHCPSnoopStatus
	snoopRules         []service.OmadaDHCPSnoopRule
	multicasts         []service.OmadaLANMulticastRule
}

func (s *stubOmadaSvc) Info(_ context.Context, opts service.OmadaOptions) (*service.OmadaInfo, error) {
	s.calls++
	s.lastOpts = opts
	return s.info, s.err
}

func (s *stubOmadaSvc) ListNetworks(_ context.Context, opts service.OmadaOptions) ([]service.OmadaNetwork, error) {
	s.calls++
	s.lastOpts = opts
	return s.networks, s.err
}

func (s *stubOmadaSvc) ListACLs(_ context.Context, opts service.OmadaOptions) ([]service.OmadaACLRule, error) {
	s.calls++
	s.lastOpts = opts
	return s.acls, s.err
}

func (s *stubOmadaSvc) ListClients(_ context.Context, opts service.OmadaOptions) ([]service.OmadaClient, error) {
	s.calls++
	s.lastOpts = opts
	return s.clients, s.err
}

func (s *stubOmadaSvc) Inventory(_ context.Context, opts service.OmadaOptions) (*service.OmadaInventory, error) {
	s.calls++
	s.lastOpts = opts
	return s.inventory, s.err
}

func (s *stubOmadaSvc) Import(_ context.Context, opts service.OmadaOptions) (*service.OmadaImport, error) {
	s.calls++
	s.lastOpts = opts
	return s.imp, s.err
}

func (s *stubOmadaSvc) Plan(_ context.Context, opts service.OmadaOptions, _ string) (*service.OmadaPlan, error) {
	s.calls++
	s.lastOpts = opts
	return s.plan, s.err
}

func (s *stubOmadaSvc) ACLOrder(_ context.Context, opts service.OmadaOptions, req service.OmadaACLOrderRequest, dryRun bool) (*service.OmadaACLOrderResult, error) {
	s.calls++
	s.lastOpts = opts
	return &service.OmadaACLOrderResult{Scope: req.Scope, DryRun: dryRun}, s.err
}

func (s *stubOmadaSvc) ApplyACL(_ context.Context, opts service.OmadaOptions, req service.OmadaACLApplyRequest) (*service.OmadaACLApplyResult, error) {
	s.calls++
	s.lastOpts = opts
	s.lastApplyReq = req
	return s.apply, s.err
}

func (s *stubOmadaSvc) ListPortForwardings(_ context.Context, opts service.OmadaOptions) ([]service.OmadaPortForwarding, error) {
	s.calls++
	s.lastOpts = opts
	return s.portFwd, s.err
}

func (s *stubOmadaSvc) ListOneToOneNAT(_ context.Context, opts service.OmadaOptions) ([]service.OmadaOneToOneNAT, error) {
	s.calls++
	s.lastOpts = opts
	return s.oneToOne, s.err
}

func (s *stubOmadaSvc) GetALGSettings(_ context.Context, opts service.OmadaOptions) (*service.OmadaALGSettings, error) {
	s.calls++
	s.lastOpts = opts
	return s.alg, s.err
}

func (s *stubOmadaSvc) GetFirewallSettings(_ context.Context, opts service.OmadaOptions) (*service.OmadaFirewallSettings, error) {
	s.calls++
	s.lastOpts = opts
	return s.firewall, s.err
}

func (s *stubOmadaSvc) NatFacts(_ context.Context, opts service.OmadaOptions) (*service.OmadaNatFacts, error) {
	s.calls++
	s.lastOpts = opts
	return s.natFacts, s.err
}

func (s *stubOmadaSvc) GetUplinkInfo(_ context.Context, opts service.OmadaOptions, macs []string) ([]service.OmadaUplinkInfo, error) {
	s.calls++
	s.lastOpts = opts
	s.lastMACs = macs
	return s.uplink, s.err
}

func (s *stubOmadaSvc) ListSwitchPorts(_ context.Context, opts service.OmadaOptions, _ string) ([]service.OmadaSwitchPort, error) {
	s.calls++
	s.lastOpts = opts
	return s.switchPorts, s.err
}

func (s *stubOmadaSvc) ListGatewayDHCPUsers(_ context.Context, opts service.OmadaOptions, gatewayMAC string) ([]service.OmadaGatewayDHCPUser, error) {
	s.calls++
	s.lastOpts = opts
	s.lastGWMAC = gatewayMAC
	return s.dhcpUsers, s.err
}

func (s *stubOmadaSvc) GetClientTopology(_ context.Context, opts service.OmadaOptions, clientMAC string) ([]service.OmadaClientTopologyNode, error) {
	s.calls++
	s.lastOpts = opts
	s.lastClientMAC = clientMAC
	return s.topoNodes, s.err
}

func (s *stubOmadaSvc) DiagnoseDHCPPath(_ context.Context, opts service.OmadaOptions, req service.OmadaDHCPPathRequest) (*service.OmadaDHCPPathReport, error) {
	s.calls++
	s.lastOpts = opts
	s.lastPathReq = req
	return s.dhcpPath, s.err
}

func (s *stubOmadaSvc) GetDHCPServerInfo(_ context.Context, opts service.OmadaOptions, _ string) (*service.OmadaDHCPServerInfo, error) {
	s.calls++
	s.lastOpts = opts
	return s.dhcpInfo, s.err
}

func (s *stubOmadaSvc) GetDHCPSnoopStatus(_ context.Context, opts service.OmadaOptions) (*service.OmadaDHCPSnoopStatus, error) {
	s.calls++
	s.lastOpts = opts
	return s.snoopStatus, s.err
}

func (s *stubOmadaSvc) ListDHCPSnoops(_ context.Context, opts service.OmadaOptions) ([]service.OmadaDHCPSnoopRule, error) {
	s.calls++
	s.lastOpts = opts
	return s.snoopRules, s.err
}

func (s *stubOmadaSvc) ListLANMulticasts(_ context.Context, opts service.OmadaOptions) ([]service.OmadaLANMulticastRule, error) {
	s.calls++
	s.lastOpts = opts
	return s.multicasts, s.err
}

func (s *stubOmadaSvc) ListLanProfiles(_ context.Context, opts service.OmadaOptions) ([]service.OmadaLanProfile, error) {
	s.calls++
	s.lastOpts = opts
	return s.profiles, s.err
}

func (s *stubOmadaSvc) PlanPort(_ context.Context, opts service.OmadaOptions, req service.OmadaPortProfileRequest) (*service.OmadaPortPlan, error) {
	s.calls++
	s.lastOpts = opts
	s.lastPortReq = req
	return s.portPlan, s.err
}

func (s *stubOmadaSvc) ApplyPortProfile(_ context.Context, opts service.OmadaOptions, req service.OmadaPortProfileRequest, dryRun bool) (*service.OmadaPortProfileApplyResult, error) {
	s.calls++
	s.lastOpts = opts
	s.lastPortReq = req
	s.lastDryRun = dryRun
	if s.portApply == nil {
		return nil, s.err // error path: the result is never built
	}
	res := *s.portApply
	res.DryRun = dryRun // mirror the arg so handlers can be asserted on the wire
	return &res, s.err
}

func (s *stubOmadaSvc) PlanLAN(_ context.Context, opts service.OmadaOptions, req service.OmadaLANRequest) (*service.OmadaLANPlan, error) {
	s.lastOpts = opts
	if s.err != nil {
		return nil, s.err
	}
	return &service.OmadaLANPlan{Action: "create", Network: req.Name}, nil
}

func TestDispatchOmadaPlanApplyLAN(t *testing.T) {
	hermeticCreds(t)
	stub := &stubOmadaSvc{}
	args := map[string]interface{}{"host": "omada.local", "client_id": "a", "client_secret": "b", "name": "iot"}
	text, isErr := serverWithOmadaStub(stub).DispatchToolForTest(context.Background(), "omada_plan_lan", args)
	if isErr || !strings.Contains(text, `"action": "create"`) {
		t.Fatalf("plan = (%q, %v)", text, isErr)
	}
	text, isErr = serverWithOmadaStub(stub).DispatchToolForTest(context.Background(), "omada_apply_lan", args)
	if isErr || !strings.Contains(text, `"dry_run": true`) {
		t.Fatalf("apply dry = (%q, %v)", text, isErr)
	}
	if text, isErr := serverWithOmadaStub(stub).DispatchToolForTest(context.Background(), "omada_plan_lan", map[string]interface{}{
		"host": "omada.local", "client_id": "a", "client_secret": "b",
	}); !isErr || !strings.Contains(text, "name parameter is required") {
		t.Errorf("missing name = (%q, %v)", text, isErr)
	}
	errStub := &stubOmadaSvc{err: errors.New("boom")}
	if text, isErr := serverWithOmadaStub(errStub).DispatchToolForTest(context.Background(), "omada_plan_lan", args); !isErr || !strings.Contains(text, "omada lan plan request failed") {
		t.Errorf("plan err = (%q, %v)", text, isErr)
	}
	if text, isErr := serverWithOmadaStub(errStub).DispatchToolForTest(context.Background(), "omada_apply_lan", args); !isErr || !strings.Contains(text, "omada lan apply failed") {
		t.Errorf("apply err = (%q, %v)", text, isErr)
	}
	if text, isErr := serverWithOmadaStub(stub).DispatchToolForTest(context.Background(), "omada_apply_lan", map[string]interface{}{
		"client_id": "a", "client_secret": "b", "name": "iot",
	}); !isErr || !strings.Contains(text, "host") {
		t.Errorf("missing host apply = (%q, %v)", text, isErr)
	}
}

func (s *stubOmadaSvc) ApplyLAN(_ context.Context, opts service.OmadaOptions, req service.OmadaLANRequest, dryRun bool) (*service.OmadaLANApplyResult, error) {
	s.lastOpts = opts
	if s.err != nil {
		return nil, s.err
	}
	return &service.OmadaLANApplyResult{Outcome: "created", DryRun: dryRun}, nil
}

func (s *stubOmadaSvc) ListSSIDs(_ context.Context, opts service.OmadaOptions) (*service.OmadaSSIDInventory, error) {
	s.lastOpts = opts
	if s.err != nil {
		return nil, s.err
	}
	return &service.OmadaSSIDInventory{
		Groups: []service.OmadaWLANGroup{{ID: "g1", Name: "Default"}},
		SSIDs:  []service.OmadaSSID{{ID: "s1", Name: "iot-wifi", SSID: "iot", Enabled: true, VLANID: 60}},
	}, nil
}

func (s *stubOmadaSvc) PlanNat(_ context.Context, opts service.OmadaOptions, req service.OmadaNatApplyRequest) (*providers.NatPlan, error) {
	s.lastOpts = opts
	if s.err != nil {
		return nil, s.err
	}
	return &providers.NatPlan{Provider: "omada", DryRun: true, Outcome: "refused", Before: "[]", Warnings: []string{"stub refusal"}}, nil
}

func (s *stubOmadaSvc) ApplyNat(_ context.Context, opts service.OmadaOptions, req service.OmadaNatApplyRequest) (*providers.NatApplyResult, error) {
	s.lastOpts = opts
	if s.err != nil {
		return nil, s.err
	}
	return &providers.NatApplyResult{Provider: "omada", DryRun: req.DryRun, Outcome: "refused", Before: "[]", After: "[]", Warnings: []string{"stub refusal"}}, nil
}

func (s *stubOmadaSvc) GetClientReservation(_ context.Context, opts service.OmadaOptions, clientMAC string) (*service.OmadaClientReservation, error) {
	s.lastOpts = opts
	s.lastClientMAC = clientMAC
	if s.err != nil {
		return nil, s.err
	}
	return &service.OmadaClientReservation{ClientMAC: clientMAC, StateToken: "tok", Note: service.ReservationNote}, nil
}

func (s *stubOmadaSvc) PlanClientReservation(_ context.Context, opts service.OmadaOptions, req service.OmadaClientReservationRequest) (*service.OmadaClientReservationPlan, error) {
	s.lastOpts = opts
	if s.err != nil {
		return nil, s.err
	}
	return &service.OmadaClientReservationPlan{Action: "create", ClientMAC: req.ClientMAC, IP: req.IP, StateToken: "tok"}, nil
}

func (s *stubOmadaSvc) ApplyClientReservation(_ context.Context, opts service.OmadaOptions, req service.OmadaClientReservationRequest, dryRun bool) (*service.OmadaClientReservationResult, error) {
	s.lastOpts = opts
	s.lastDryRun = dryRun
	s.lastReservationReq = req
	if s.err != nil {
		return nil, s.err
	}
	return &service.OmadaClientReservationResult{Outcome: "create", DryRun: dryRun}, nil
}

func (s *stubOmadaSvc) PlanSSID(_ context.Context, opts service.OmadaOptions, req service.OmadaSSIDRequest) (*service.OmadaSSIDPlan, error) {
	s.lastOpts = opts
	if s.err != nil {
		return nil, s.err
	}
	return &service.OmadaSSIDPlan{Action: "create", Name: req.Name}, nil
}

func (s *stubOmadaSvc) ApplySSID(_ context.Context, opts service.OmadaOptions, req service.OmadaSSIDRequest, dryRun bool) (*service.OmadaSSIDApplyResult, error) {
	s.lastOpts = opts
	if s.err != nil {
		return nil, s.err
	}
	return &service.OmadaSSIDApplyResult{Outcome: "created", DryRun: dryRun}, nil
}

func TestDispatchOmadaPlanApplySSID(t *testing.T) {
	stub := &stubOmadaSvc{}
	args := map[string]interface{}{"host": "omada.local", "client_id": "a", "client_secret": "b", "name": "iot-wifi", "ssid": "iot"}
	text, isErr := serverWithOmadaStub(stub).DispatchToolForTest(context.Background(), "omada_list_ssids", args)
	if isErr || !strings.Contains(text, `"ssid": "iot"`) {
		t.Fatalf("list = (%q, %v)", text, isErr)
	}
	text, isErr = serverWithOmadaStub(stub).DispatchToolForTest(context.Background(), "omada_plan_ssid", args)
	if isErr || !strings.Contains(text, `"action": "create"`) {
		t.Fatalf("plan = (%q, %v)", text, isErr)
	}
	text, isErr = serverWithOmadaStub(stub).DispatchToolForTest(context.Background(), "omada_apply_ssid", args)
	if isErr || !strings.Contains(text, `"dry_run": true`) {
		t.Fatalf("apply dry = (%q, %v)", text, isErr)
	}
	if text, isErr := serverWithOmadaStub(stub).DispatchToolForTest(context.Background(), "omada_plan_ssid", map[string]interface{}{
		"host": "omada.local", "client_id": "a", "client_secret": "b",
	}); !isErr || !strings.Contains(text, "name or ssid parameter is required") {
		t.Errorf("missing name = (%q, %v)", text, isErr)
	}
	errStub := &stubOmadaSvc{err: errors.New("boom")}
	if text, isErr := serverWithOmadaStub(errStub).DispatchToolForTest(context.Background(), "omada_list_ssids", args); !isErr || !strings.Contains(text, "omada ssids request failed") {
		t.Errorf("list err = (%q, %v)", text, isErr)
	}
	if text, isErr := serverWithOmadaStub(errStub).DispatchToolForTest(context.Background(), "omada_plan_ssid", args); !isErr || !strings.Contains(text, "omada ssid plan request failed") {
		t.Errorf("plan err = (%q, %v)", text, isErr)
	}
	if text, isErr := serverWithOmadaStub(errStub).DispatchToolForTest(context.Background(), "omada_apply_ssid", args); !isErr || !strings.Contains(text, "omada ssid apply failed") {
		t.Errorf("apply err = (%q, %v)", text, isErr)
	}
}

func sliceEq(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func sliceEqInt(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// stubOpnsenseSvc is a hermetic stand-in for the OPNsense observation surface.
func (s *stubOpnsenseSvc) FirewallLog(_ context.Context, _ service.OpnsenseOptions, _ service.OpnsenseFirewallLogQuery) (service.OpnsenseFirewallLogPage, error) {
	return service.OpnsenseFirewallLogPage{}, nil
}

func (s *stubOpnsenseSvc) FirewallLogStats(_ context.Context, _ service.OpnsenseOptions, _ int, _ string) ([]service.OpnsenseFirewallLogStat, error) {
	return nil, nil
}

type stubOpnsenseSvc struct {
	info         *service.OpnsenseInfo
	interfaces   []service.OpnsenseInterface
	rules        []service.OpnsenseFirewallRule
	clients      []service.OpnsenseClient
	portFwd      []service.OpnsenseNatRule
	oneToOne     []service.OpnsenseNatRule
	sourceNat    []service.OpnsenseNatRule
	aliases      []service.OpnsenseAlias
	services     []service.OpnsenseServiceStatus
	gateways     []service.OpnsenseGatewayStatus
	bridges      []service.OpnsenseBridge
	ifSettings   []service.OpnsenseIfSetting
	dnsmasq      *service.OpnsenseDnsmasqSettings
	unbound      *service.OpnsenseUnboundSettings
	pfStats      *service.OpnsensePfStatistics
	routes       []service.OpnsenseKernelRoute
	natMode      string
	natSummary   *service.OpnsenseNatSummary
	inventory    *service.OpnsenseInventory
	planResult   *providers.NatPlan
	applyResult  *providers.NatApplyResult
	lastApplyReq service.OpnsenseNatApplyRequest
	err          error
	lastOpts     service.OpnsenseOptions
}

func (s *stubOpnsenseSvc) Info(_ context.Context, opts service.OpnsenseOptions) (*service.OpnsenseInfo, error) {
	s.lastOpts = opts
	return s.info, s.err
}

func (s *stubOpnsenseSvc) ListInterfaces(_ context.Context, opts service.OpnsenseOptions) ([]service.OpnsenseInterface, error) {
	s.lastOpts = opts
	return s.interfaces, s.err
}

func (s *stubOpnsenseSvc) ListFirewallRules(_ context.Context, opts service.OpnsenseOptions) ([]service.OpnsenseFirewallRule, error) {
	s.lastOpts = opts
	return s.rules, s.err
}

func (s *stubOpnsenseSvc) GetFirewallRule(_ context.Context, opts service.OpnsenseOptions, uuid string) (*service.OpnsenseFirewallRule, error) {
	s.lastOpts = opts
	if s.err != nil {
		return nil, s.err
	}
	for i := range s.rules {
		if s.rules[i].UUID == uuid {
			return &s.rules[i], nil
		}
	}
	if len(s.rules) > 0 {
		return &s.rules[0], nil
	}
	return nil, fmt.Errorf("firewall rule %q not found", uuid)
}

func (s *stubOpnsenseSvc) ListClients(_ context.Context, opts service.OpnsenseOptions) ([]service.OpnsenseClient, error) {
	s.lastOpts = opts
	return s.clients, s.err
}

func (s *stubOpnsenseSvc) ListPortForwardRules(_ context.Context, opts service.OpnsenseOptions) ([]service.OpnsenseNatRule, error) {
	s.lastOpts = opts
	return s.portFwd, s.err
}

func (s *stubOpnsenseSvc) ListOneToOneRules(_ context.Context, opts service.OpnsenseOptions) ([]service.OpnsenseNatRule, error) {
	s.lastOpts = opts
	return s.oneToOne, s.err
}

func (s *stubOpnsenseSvc) ListSourceNatRules(_ context.Context, opts service.OpnsenseOptions) ([]service.OpnsenseNatRule, error) {
	s.lastOpts = opts
	return s.sourceNat, s.err
}

func (s *stubOpnsenseSvc) ListAliases(_ context.Context, opts service.OpnsenseOptions) ([]service.OpnsenseAlias, error) {
	s.lastOpts = opts
	return s.aliases, s.err
}

func (s *stubOpnsenseSvc) ListServices(_ context.Context, opts service.OpnsenseOptions) ([]service.OpnsenseServiceStatus, error) {
	s.lastOpts = opts
	return s.services, s.err
}

func (s *stubOpnsenseSvc) ListGateways(_ context.Context, opts service.OpnsenseOptions) ([]service.OpnsenseGatewayStatus, error) {
	s.lastOpts = opts
	return s.gateways, s.err
}

func (s *stubOpnsenseSvc) ListBridges(_ context.Context, opts service.OpnsenseOptions) ([]service.OpnsenseBridge, error) {
	s.lastOpts = opts
	return s.bridges, s.err
}

func (s *stubOpnsenseSvc) ListInterfaceSettings(_ context.Context, opts service.OpnsenseOptions) ([]service.OpnsenseIfSetting, error) {
	s.lastOpts = opts
	return s.ifSettings, s.err
}

func (s *stubOpnsenseSvc) GetDnsmasqSettings(_ context.Context, opts service.OpnsenseOptions) (*service.OpnsenseDnsmasqSettings, error) {
	s.lastOpts = opts
	return s.dnsmasq, s.err
}

func (s *stubOpnsenseSvc) GetUnboundSettings(_ context.Context, opts service.OpnsenseOptions) (*service.OpnsenseUnboundSettings, error) {
	s.lastOpts = opts
	return s.unbound, s.err
}

func (s *stubOpnsenseSvc) ListUnboundOverrides(_ context.Context, opts service.OpnsenseOptions) ([]service.OpnsenseUnboundHostOverride, error) {
	s.lastOpts = opts
	if s.err != nil {
		return nil, s.err
	}
	if s.unbound != nil {
		return s.unbound.Hosts, nil
	}
	return []service.OpnsenseUnboundHostOverride{{Hostname: "nas", IP: "10.0.40.10"}}, nil
}

func (s *stubOpnsenseSvc) GetUnboundStatus(_ context.Context, opts service.OpnsenseOptions) (bool, error) {
	s.lastOpts = opts
	if s.err != nil {
		return false, s.err
	}
	if s.unbound != nil {
		return s.unbound.Running, nil
	}
	return true, nil
}

func (s *stubOpnsenseSvc) GetPfStatistics(_ context.Context, opts service.OpnsenseOptions) (*service.OpnsensePfStatistics, error) {
	s.lastOpts = opts
	return s.pfStats, s.err
}

func (s *stubOpnsenseSvc) ListKernelRoutes(_ context.Context, opts service.OpnsenseOptions) ([]service.OpnsenseKernelRoute, error) {
	s.lastOpts = opts
	return s.routes, s.err
}

func (s *stubOpnsenseSvc) ListRouterAdvertisements(_ context.Context, opts service.OpnsenseOptions) ([]service.OpnsenseRouterAdvertisement, error) {
	s.lastOpts = opts
	return []service.OpnsenseRouterAdvertisement{{Interface: "opt1", State: "disabled"}}, s.err
}
func (s *stubOpnsenseSvc) ListKeaSubnets(_ context.Context, opts service.OpnsenseOptions) ([]service.OpnsenseKeaSubnet, error) {
	s.lastOpts = opts
	if s.err != nil {
		return nil, s.err
	}
	return []service.OpnsenseKeaSubnet{{UUID: "s1", Subnet: "10.0.10.0/24"}}, nil
}

func (s *stubOpnsenseSvc) ListKeaReservations(_ context.Context, opts service.OpnsenseOptions) ([]service.OpnsenseKeaReservation, error) {
	s.lastOpts = opts
	if s.err != nil {
		return nil, s.err
	}
	return []service.OpnsenseKeaReservation{{UUID: "r1", IP: "10.0.10.20"}}, nil
}

func (s *stubOpnsenseSvc) ListWireGuardServers(_ context.Context, opts service.OpnsenseOptions) ([]service.OpnsenseWireGuardServer, error) {
	s.lastOpts = opts
	if s.err != nil {
		return nil, s.err
	}
	return []service.OpnsenseWireGuardServer{{UUID: "s1", Name: "home-wg"}}, nil
}

func (s *stubOpnsenseSvc) ListWireGuardClients(_ context.Context, opts service.OpnsenseOptions) ([]service.OpnsenseWireGuardClient, error) {
	s.lastOpts = opts
	if s.err != nil {
		return nil, s.err
	}
	return []service.OpnsenseWireGuardClient{{UUID: "p1", Pubkey: "pub1"}}, nil
}

func (s *stubOpnsenseSvc) GetWireGuardStatus(_ context.Context, opts service.OpnsenseOptions) (*service.OpnsenseWireGuardStatus, error) {
	s.lastOpts = opts
	if s.err != nil {
		return nil, s.err
	}
	return &service.OpnsenseWireGuardStatus{Running: true}, nil
}

func (s *stubOpnsenseSvc) GetOutboundNatMode(_ context.Context, opts service.OpnsenseOptions) (string, error) {
	s.lastOpts = opts
	return s.natMode, s.err
}

func (s *stubOpnsenseSvc) GetNAT(_ context.Context, opts service.OpnsenseOptions) (*service.OpnsenseNatSummary, error) {
	s.lastOpts = opts
	return s.natSummary, s.err
}

func (s *stubOpnsenseSvc) Inventory(_ context.Context, opts service.OpnsenseOptions) (*service.OpnsenseInventory, error) {
	s.lastOpts = opts
	return s.inventory, s.err
}

func (s *stubOpnsenseSvc) PlanNat(_ context.Context, opts service.OpnsenseOptions, _ service.OpnsenseNatApplyRequest) (*providers.NatPlan, error) {
	s.lastOpts = opts
	return s.planResult, s.err
}

func (s *stubOpnsenseSvc) ApplyNat(_ context.Context, opts service.OpnsenseOptions, req service.OpnsenseNatApplyRequest) (*providers.NatApplyResult, error) {
	s.lastOpts = opts
	s.lastApplyReq = req
	return s.applyResult, s.err
}

func (s *stubOpnsenseSvc) ListVLANs(_ context.Context, opts service.OpnsenseOptions) ([]service.OpnsenseVLAN, error) {
	s.lastOpts = opts
	if s.err != nil {
		return nil, s.err
	}
	return []service.OpnsenseVLAN{{UUID: "v1", Parent: "igb0", Tag: 60}}, nil
}

func (s *stubOpnsenseSvc) PlanVLAN(_ context.Context, opts service.OpnsenseOptions, req service.OpnsenseVLANRequest) (*service.OpnsenseVLANPlan, error) {
	s.lastOpts = opts
	if s.err != nil {
		return nil, s.err
	}
	return &service.OpnsenseVLANPlan{Action: "create", Kind: "vlan", Warning: "GUI"}, nil
}

func (s *stubOpnsenseSvc) ApplyVLAN(_ context.Context, opts service.OpnsenseOptions, req service.OpnsenseVLANRequest, dryRun bool) (*service.OpnsenseVLANApplyResult, error) {
	s.lastOpts = opts
	if s.err != nil {
		return nil, s.err
	}
	return &service.OpnsenseVLANApplyResult{Outcome: "create", Kind: "vlan", DryRun: dryRun, Warning: "GUI"}, nil
}

func (s *stubOpnsenseSvc) PlanFilter(_ context.Context, opts service.OpnsenseOptions, req service.OpnsenseFilterRequest) (*service.OpnsenseFilterPlan, error) {
	s.lastOpts = opts
	if s.err != nil {
		return nil, s.err
	}
	return &service.OpnsenseFilterPlan{Action: "create", Kind: "filter"}, nil
}

func (s *stubOpnsenseSvc) ApplyFilter(_ context.Context, opts service.OpnsenseOptions, req service.OpnsenseFilterRequest, dryRun bool) (*service.OpnsenseFilterApplyResult, error) {
	s.lastOpts = opts
	if s.err != nil {
		return nil, s.err
	}
	return &service.OpnsenseFilterApplyResult{Outcome: "create", Kind: "filter", DryRun: dryRun}, nil
}

func (s *stubOpnsenseSvc) PlanUnboundOverride(_ context.Context, opts service.OpnsenseOptions, req service.OpnsenseUnboundOverrideRequest) (*service.OpnsenseUnboundOverridePlan, error) {
	s.lastOpts = opts
	if s.err != nil {
		return nil, s.err
	}
	return &service.OpnsenseUnboundOverridePlan{Action: "create", Hostname: req.Hostname, Domain: req.Domain, IP: req.IP}, nil
}

func (s *stubOpnsenseSvc) ApplyUnboundOverride(_ context.Context, opts service.OpnsenseOptions, req service.OpnsenseUnboundOverrideRequest, dryRun bool) (*service.OpnsenseUnboundOverrideApplyResult, error) {
	s.lastOpts = opts
	if s.err != nil {
		return nil, s.err
	}
	return &service.OpnsenseUnboundOverrideApplyResult{Outcome: "create", Hostname: req.Hostname, Domain: req.Domain, IP: req.IP, DryRun: dryRun}, nil
}

func (s *stubOpnsenseSvc) PlanDHCP(_ context.Context, opts service.OpnsenseOptions, req service.OpnsenseDHCPRequest) (*service.OpnsenseDHCPPlan, error) {
	s.lastOpts = opts
	if s.err != nil {
		return nil, s.err
	}
	return &service.OpnsenseDHCPPlan{Action: "create", Backend: "dnsmasq", Kind: firstNonEmptyTest(req.Kind, "range")}, nil
}

func (s *stubOpnsenseSvc) ApplyDHCP(_ context.Context, opts service.OpnsenseOptions, req service.OpnsenseDHCPRequest, dryRun bool) (*service.OpnsenseDHCPApplyResult, error) {
	s.lastOpts = opts
	if s.err != nil {
		return nil, s.err
	}
	return &service.OpnsenseDHCPApplyResult{Outcome: "create", Backend: "dnsmasq", Kind: firstNonEmptyTest(req.Kind, "range"), DryRun: dryRun}, nil
}

func firstNonEmptyTest(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func TestDispatchOpnsenseDHCP(t *testing.T) {
	stub := &stubOpnsenseSvc{}
	args := map[string]interface{}{"host": "fw.local", "api_key": "k", "api_secret": "s", "start": "10.0.10.100", "end": "10.0.10.200"}
	text, isErr := serverWithOpnsenseStub(stub).DispatchToolForTest(context.Background(), "opnsense_plan_dhcp", args)
	if isErr || !strings.Contains(text, `"action": "create"`) {
		t.Fatalf("plan = (%q, %v)", text, isErr)
	}
	text, isErr = serverWithOpnsenseStub(stub).DispatchToolForTest(context.Background(), "opnsense_apply_dhcp", args)
	if isErr || !strings.Contains(text, `"dry_run": true`) {
		t.Fatalf("apply = (%q, %v)", text, isErr)
	}
}

func TestDispatchOpnsenseFilter(t *testing.T) {
	stub := &stubOpnsenseSvc{}
	args := map[string]interface{}{"host": "fw.local", "api_key": "k", "api_secret": "s", "source": "lan", "destination": "iot", "action": "block"}
	text, isErr := serverWithOpnsenseStub(stub).DispatchToolForTest(context.Background(), "opnsense_plan_filter", args)
	if isErr || !strings.Contains(text, `"action": "create"`) {
		t.Fatalf("plan = (%q, %v)", text, isErr)
	}
	text, isErr = serverWithOpnsenseStub(stub).DispatchToolForTest(context.Background(), "opnsense_apply_filter", args)
	if isErr || !strings.Contains(text, `"dry_run": true`) {
		t.Fatalf("apply = (%q, %v)", text, isErr)
	}
	errStub := &stubOpnsenseSvc{err: errors.New("boom")}
	if text, isErr := serverWithOpnsenseStub(errStub).DispatchToolForTest(context.Background(), "opnsense_plan_filter", args); !isErr || !strings.Contains(text, "opnsense filter plan request failed") {
		t.Errorf("plan err = (%q, %v)", text, isErr)
	}
	if text, isErr := serverWithOpnsenseStub(errStub).DispatchToolForTest(context.Background(), "opnsense_apply_filter", args); !isErr || !strings.Contains(text, "opnsense filter apply failed") {
		t.Errorf("apply err = (%q, %v)", text, isErr)
	}
}

func TestDispatchOpnsenseUnbound(t *testing.T) {
	stub := &stubOpnsenseSvc{unbound: &service.OpnsenseUnboundSettings{Enabled: true, Running: true, Hosts: []service.OpnsenseUnboundHostOverride{{Hostname: "nas", IP: "10.0.40.10"}}}}
	args := map[string]interface{}{"host": "fw.local", "api_key": "k", "api_secret": "s", "hostname": "printer", "domain": "home.example", "ip": "10.0.10.20"}
	text, isErr := serverWithOpnsenseStub(stub).DispatchToolForTest(context.Background(), "opnsense_get_unbound_settings", args)
	if isErr || !strings.Contains(text, `"enabled": true`) {
		t.Fatalf("settings = (%q, %v)", text, isErr)
	}
	text, isErr = serverWithOpnsenseStub(stub).DispatchToolForTest(context.Background(), "opnsense_list_unbound_overrides", args)
	if isErr || !strings.Contains(text, `"hostname": "nas"`) {
		t.Fatalf("list = (%q, %v)", text, isErr)
	}
	text, isErr = serverWithOpnsenseStub(stub).DispatchToolForTest(context.Background(), "opnsense_get_unbound_status", args)
	if isErr || !strings.Contains(text, `"running": true`) {
		t.Fatalf("status = (%q, %v)", text, isErr)
	}
	text, isErr = serverWithOpnsenseStub(stub).DispatchToolForTest(context.Background(), "opnsense_plan_unbound_override", args)
	if isErr || !strings.Contains(text, `"action": "create"`) {
		t.Fatalf("plan = (%q, %v)", text, isErr)
	}
	text, isErr = serverWithOpnsenseStub(stub).DispatchToolForTest(context.Background(), "opnsense_apply_unbound_override", args)
	if isErr || !strings.Contains(text, `"dry_run": true`) {
		t.Fatalf("apply = (%q, %v)", text, isErr)
	}
	errStub := &stubOpnsenseSvc{err: errors.New("boom")}
	if text, isErr := serverWithOpnsenseStub(errStub).DispatchToolForTest(context.Background(), "opnsense_get_unbound_settings", args); !isErr || !strings.Contains(text, "opnsense unbound settings request failed") {
		t.Errorf("settings err = (%q, %v)", text, isErr)
	}
	if text, isErr := serverWithOpnsenseStub(errStub).DispatchToolForTest(context.Background(), "opnsense_list_unbound_overrides", args); !isErr || !strings.Contains(text, "opnsense unbound overrides request failed") {
		t.Errorf("list err = (%q, %v)", text, isErr)
	}
	if text, isErr := serverWithOpnsenseStub(errStub).DispatchToolForTest(context.Background(), "opnsense_get_unbound_status", args); !isErr || !strings.Contains(text, "opnsense unbound status request failed") {
		t.Errorf("status err = (%q, %v)", text, isErr)
	}
	if text, isErr := serverWithOpnsenseStub(errStub).DispatchToolForTest(context.Background(), "opnsense_plan_unbound_override", args); !isErr || !strings.Contains(text, "opnsense unbound override plan request failed") {
		t.Errorf("plan err = (%q, %v)", text, isErr)
	}
	if text, isErr := serverWithOpnsenseStub(errStub).DispatchToolForTest(context.Background(), "opnsense_apply_unbound_override", args); !isErr || !strings.Contains(text, "opnsense unbound override apply failed") {
		t.Errorf("apply err = (%q, %v)", text, isErr)
	}
}

func TestDispatchOpnsenseVLAN(t *testing.T) {
	stub := &stubOpnsenseSvc{}
	args := map[string]interface{}{"host": "fw.local", "api_key": "k", "api_secret": "s", "parent": "igb0", "tag": 60.0}
	text, isErr := serverWithOpnsenseStub(stub).DispatchToolForTest(context.Background(), "opnsense_list_vlans", args)
	if isErr || !strings.Contains(text, `"tag": 60`) {
		t.Fatalf("list = (%q, %v)", text, isErr)
	}
	text, isErr = serverWithOpnsenseStub(stub).DispatchToolForTest(context.Background(), "opnsense_plan_vlan", args)
	if isErr || !strings.Contains(text, `"action": "create"`) {
		t.Fatalf("plan = (%q, %v)", text, isErr)
	}
	text, isErr = serverWithOpnsenseStub(stub).DispatchToolForTest(context.Background(), "opnsense_apply_vlan", args)
	if isErr || !strings.Contains(text, `"dry_run": true`) {
		t.Fatalf("apply = (%q, %v)", text, isErr)
	}
	errStub := &stubOpnsenseSvc{err: errors.New("boom")}
	if text, isErr := serverWithOpnsenseStub(errStub).DispatchToolForTest(context.Background(), "opnsense_list_vlans", args); !isErr || !strings.Contains(text, "opnsense vlans request failed") {
		t.Errorf("list err = (%q, %v)", text, isErr)
	}
	if text, isErr := serverWithOpnsenseStub(errStub).DispatchToolForTest(context.Background(), "opnsense_plan_vlan", args); !isErr || !strings.Contains(text, "opnsense vlan plan request failed") {
		t.Errorf("plan err = (%q, %v)", text, isErr)
	}
	if text, isErr := serverWithOpnsenseStub(errStub).DispatchToolForTest(context.Background(), "opnsense_apply_vlan", args); !isErr || !strings.Contains(text, "opnsense vlan apply failed") {
		t.Errorf("apply err = (%q, %v)", text, isErr)
	}
}

// stubTopoSvc is a hermetic stand-in for the cross-provider topology report.
type stubTopoSvc struct {
	report *service.TopologyReport
	err    error
	opts   service.TopologyOptions
	calls  int
}

func (s *stubTopoSvc) Report(_ context.Context, opts service.TopologyOptions) (*service.TopologyReport, error) {
	s.calls++
	s.opts = opts
	return s.report, s.err
}

func serverWithOpnsenseStub(stub *stubOpnsenseSvc) *Server {
	omada, opnsense := credEnvReaders()
	return useInfoStub(&Server{
		reader:          &bytes.Buffer{},
		writer:          &bytes.Buffer{},
		checkSvc:        service.NewCheckService(),
		opnsenseSvc:     stub,
		topoSvc:         &stubTopoSvc{},
		credEnv:         omada,
		opnsenseCredEnv: opnsense,
	})
}

func serverWithOmadaStub(stub *stubOmadaSvc) *Server {
	omada, opnsense := credEnvReaders()
	return useInfoStub(&Server{
		reader:          &bytes.Buffer{},
		writer:          &bytes.Buffer{},
		checkSvc:        service.NewCheckService(),
		omadaSvc:        stub,
		topoSvc:         &stubTopoSvc{},
		credEnv:         omada,
		opnsenseCredEnv: opnsense,
	})
}

func TestDispatchOmadaNatReads(t *testing.T) {
	stub := &stubOmadaSvc{
		portFwd:  []service.OmadaPortForwarding{{ID: "pf1", Name: "web", ExternalPort: "443", ForwardPort: "80", Protocol: "TCP"}},
		oneToOne: []service.OmadaOneToOneNAT{{ID: "o1", Name: "binat", ExternalIP: "203.0.113.20"}},
		alg:      &service.OmadaALGSettings{FTP: true, SIP: true},
		firewall: &service.OmadaFirewallSettings{ICMP: 30, SynCookies: true},
		natFacts: &service.OmadaNatFacts{Site: "HQ", HasManagedGateway: true, PortForwardRules: 1, OneToOneRules: 1},
	}
	server := serverWithOmadaStub(stub)
	args := map[string]interface{}{"host": "omada.local", "client_id": "cid-1", "client_secret": "pw", "site": "HQ"}

	if text, isErr := server.DispatchToolForTest(context.Background(), "omada_list_port_forwardings", args); isErr {
		t.Fatalf("port forwardings: unexpected error: %s", text)
	} else if !strings.Contains(text, `"name": "web"`) || !strings.Contains(text, `"protocol": "TCP"`) {
		t.Errorf("port forwardings JSON = %s", text)
	}
	if text, isErr := server.DispatchToolForTest(context.Background(), "omada_list_one_to_one_nat", args); isErr {
		t.Fatalf("one-to-one: unexpected error: %s", text)
	} else if !strings.Contains(text, `"external_ip": "203.0.113.20"`) {
		t.Errorf("one-to-one JSON = %s", text)
	}
	if text, isErr := server.DispatchToolForTest(context.Background(), "omada_get_nat_settings", args); isErr {
		t.Fatalf("nat settings: unexpected error: %s", text)
	} else if !strings.Contains(text, `"ftp": true`) || !strings.Contains(text, `"icmp": 30`) {
		t.Errorf("nat settings JSON = %s", text)
	}
	if text, isErr := server.DispatchToolForTest(context.Background(), "omada_nat_facts", args); isErr {
		t.Fatalf("nat facts: unexpected error: %s", text)
	} else if !strings.Contains(text, `"has_managed_gateway": true`) {
		t.Errorf("nat facts JSON = %s", text)
	}
	if stub.lastOpts.Host != "omada.local" || stub.lastOpts.Site != "HQ" {
		t.Errorf("options = %+v", stub.lastOpts)
	}
}

func TestDispatchOmadaNatReads_ServiceError(t *testing.T) {
	server := serverWithOmadaStub(&stubOmadaSvc{err: errors.New("site not found")})
	text, isErr := server.DispatchToolForTest(context.Background(), "omada_nat_facts", map[string]interface{}{
		"host": "omada.local", "client_id": "cid-1", "client_secret": "pw",
	})
	if !isErr || !strings.Contains(text, "omada nat facts request failed") || !strings.Contains(text, "site not found") {
		t.Errorf("got (%q, %v)", text, isErr)
	}
}

func TestDispatchOmadaPortReads(t *testing.T) {
	// Redirect the credential store away from the real one so the inline
	// test credentials below are the only source of truth (hermetic on any
	// runner, even one with an existing omada/default entry).
	t.Setenv("NYX_CREDENTIALS_FILE", t.TempDir()+"/credentials.json")
	// One stub per assertion so a single stub can't leak state across cases.
	uplinkStub := &stubOmadaSvc{
		uplink: []service.OmadaUplinkInfo{{MAC: "aa:bb:cc:dd:ee:01", UplinkDeviceMAC: "aa:bb:cc:dd:ee:00", UplinkDevicePort: "8"}},
	}
	if text, isErr := serverWithOmadaStub(uplinkStub).DispatchToolForTest(context.Background(), "omada_get_uplink_info",
		map[string]interface{}{"host": "omada.local", "client_id": "cid-1", "client_secret": "pw", "device_mac": "aa:bb:cc:dd:ee:01"}); isErr {
		t.Fatalf("uplink: unexpected error: %s", text)
	} else if !strings.Contains(text, `"uplink_device_port": "8"`) {
		t.Errorf("uplink JSON = %s", text)
	} else if len(uplinkStub.lastMACs) != 1 || uplinkStub.lastMACs[0] != "aa:bb:cc:dd:ee:01" {
		t.Errorf("uplink macs = %v, want [aa:bb:cc:dd:ee:01]", uplinkStub.lastMACs)
	}

	// No observed uplink → explicit note, not a bare empty array.
	if text, isErr := serverWithOmadaStub(&stubOmadaSvc{}).DispatchToolForTest(context.Background(), "omada_get_uplink_info",
		map[string]interface{}{"host": "omada.local", "client_id": "cid-1", "client_secret": "pw", "device_mac": "no:such:mac"}); isErr {
		t.Fatalf("uplink empty: unexpected error: %s", text)
	} else if !strings.Contains(text, "no uplink observed") {
		t.Errorf("uplink empty note = %s", text)
	}

	// Missing device_mac.
	if text, isErr := serverWithOmadaStub(&stubOmadaSvc{}).DispatchToolForTest(context.Background(), "omada_get_uplink_info",
		map[string]interface{}{"host": "omada.local", "client_id": "cid-1", "client_secret": "pw"}); !isErr || !strings.Contains(text, "device_mac parameter is required") {
		t.Errorf("uplink missing mac: got (%q, %v)", text, isErr)
	}

	if text, isErr := serverWithOmadaStub(&stubOmadaSvc{
		switchPorts: []service.OmadaSwitchPort{{Port: 8, SwitchMAC: "aa:bb:cc:dd:ee:00", NativeNetwork: "trusted", Tagged: []string{"gaming", "media"}}},
	}).DispatchToolForTest(context.Background(), "omada_list_switch_ports",
		map[string]interface{}{"host": "omada.local", "client_id": "cid-1", "client_secret": "pw", "switch_mac": "aa:bb:cc:dd:ee:00"}); isErr {
		t.Fatalf("switch ports: unexpected error: %s", text)
	} else if !strings.Contains(text, `"native_network": "trusted"`) || !strings.Contains(text, `"gaming"`) {
		t.Errorf("switch ports JSON = %s", text)
	}

	if text, isErr := serverWithOmadaStub(&stubOmadaSvc{
		profiles: []service.OmadaLanProfile{{ID: "lp1", Name: "trunk", NativeNetwork: "trusted", TaggedNetworks: []string{"gaming", "media"}}},
	}).DispatchToolForTest(context.Background(), "omada_list_lan_profiles",
		map[string]interface{}{"host": "omada.local", "client_id": "cid-1", "client_secret": "pw"}); isErr {
		t.Fatalf("lan profiles: unexpected error: %s", text)
	} else if !strings.Contains(text, `"name": "trunk"`) {
		t.Errorf("lan profiles JSON = %s", text)
	}

	planArgs := map[string]interface{}{"host": "omada.local", "client_id": "cid-1", "client_secret": "pw", "switch_mac": "aa:bb:cc:dd:ee:00", "port": float64(8), "native": "trusted", "tagged": "gaming,media"}
	planStub := &stubOmadaSvc{portPlan: &service.OmadaPortPlan{SwitchMAC: "aa:bb:cc:dd:ee:00", Port: 8, Outcome: "rebind", ProfileID: "lp1"}}
	if text, isErr := serverWithOmadaStub(planStub).DispatchToolForTest(context.Background(), "omada_plan_port", planArgs); isErr {
		t.Fatalf("plan port: unexpected error: %s", text)
	} else if !strings.Contains(text, `"outcome": "rebind"`) {
		t.Errorf("plan port JSON = %s", text)
	}
	// The request arguments reach the service verbatim.
	if planStub.lastPortReq.SwitchMAC != "aa:bb:cc:dd:ee:00" || planStub.lastPortReq.Port != 8 ||
		planStub.lastPortReq.Native != "trusted" || len(planStub.lastPortReq.Tagged) != 2 {
		t.Errorf("request = %+v", planStub.lastPortReq)
	}

	// Dry-run is the default: an omitted dry_run applies the true default.
	applyStub := &stubOmadaSvc{portApply: &service.OmadaPortProfileApplyResult{Outcome: "rebind", ProfileID: "lp1", Before: "{}", After: "{}"}}
	if text, isErr := serverWithOmadaStub(applyStub).DispatchToolForTest(context.Background(), "omada_apply_port_profile", planArgs); isErr {
		t.Fatalf("apply port: unexpected error: %s", text)
	} else if !strings.Contains(text, `"dry_run": true`) {
		t.Errorf("apply port JSON = %s", text)
	} else if !applyStub.lastDryRun {
		t.Error("apply port: dry_run default should reach the service as true")
	}

	// An explicit dry_run=false reaches the service and is echoed back.
	applyStub2 := &stubOmadaSvc{portApply: &service.OmadaPortProfileApplyResult{Outcome: "created_and_bound", ProfileID: "lp2"}}
	realArgs := map[string]interface{}{"host": "omada.local", "client_id": "cid-1", "client_secret": "pw", "switch_mac": "aa:bb:cc:dd:ee:00", "port": float64(8), "native": "trusted", "dry_run": false}
	if text, isErr := serverWithOmadaStub(applyStub2).DispatchToolForTest(context.Background(), "omada_apply_port_profile", realArgs); isErr {
		t.Fatalf("apply port real: unexpected error: %s", text)
	} else if !strings.Contains(text, `"dry_run": false`) || !strings.Contains(text, `"outcome": "created_and_bound"`) {
		t.Errorf("apply port real JSON = %s", text)
	} else if applyStub2.lastDryRun {
		t.Error("apply port: dry_run=false should reach the service as false")
	}

	if text, isErr := serverWithOmadaStub(&stubOmadaSvc{}).DispatchToolForTest(context.Background(), "omada_plan_port",
		map[string]interface{}{"host": "omada.local", "client_id": "cid-1", "client_secret": "pw", "switch_mac": "aa:bb:cc:dd:ee:00", "native": "trusted"}); !isErr || !strings.Contains(text, "port parameter is required") {
		t.Errorf("plan port missing port: got (%q, %v)", text, isErr)
	}

	if text, isErr := serverWithOmadaStub(&stubOmadaSvc{}).DispatchToolForTest(context.Background(), "omada_plan_port",
		map[string]interface{}{"host": "omada.local", "client_id": "cid-1", "client_secret": "pw", "port": float64(8), "native": "trusted"}); !isErr || !strings.Contains(text, "switch_mac parameter is required") {
		t.Errorf("plan port missing mac: got (%q, %v)", text, isErr)
	}

	if text, isErr := serverWithOmadaStub(&stubOmadaSvc{}).DispatchToolForTest(context.Background(), "omada_apply_port_profile",
		map[string]interface{}{"host": "omada.local", "client_id": "cid-1", "client_secret": "pw", "switch_mac": "aa:bb:cc:dd:ee:00", "port": float64(8)}); !isErr || !strings.Contains(text, "native parameter is required") {
		t.Errorf("apply port missing native: got (%q, %v)", text, isErr)
	}
}

func TestDispatchOmadaPortReads_ServiceError(t *testing.T) {
	t.Setenv("NYX_CREDENTIALS_FILE", t.TempDir()+"/credentials.json")
	server := serverWithOmadaStub(&stubOmadaSvc{err: errors.New("site not found")})
	args := map[string]interface{}{"host": "omada.local", "client_id": "cid-1", "client_secret": "pw", "switch_mac": "aa:bb:cc:dd:ee:00", "port": float64(8), "native": "trusted"}
	if text, isErr := server.DispatchToolForTest(context.Background(), "omada_plan_port", args); !isErr || !strings.Contains(text, "omada port plan request failed") {
		t.Errorf("plan: got (%q, %v)", text, isErr)
	}
	if text, isErr := server.DispatchToolForTest(context.Background(), "omada_apply_port_profile", args); !isErr || !strings.Contains(text, "omada port profile apply failed") {
		t.Errorf("apply: got (%q, %v)", text, isErr)
	}
}

func TestDispatchOpnsenseNatReads(t *testing.T) {
	stub := &stubOpnsenseSvc{
		portFwd:   []service.OpnsenseNatRule{{UUID: "n1", Protocol: "tcp", Source: "any", Destination: "10.0.40.0/24"}},
		oneToOne:  []service.OpnsenseNatRule{{UUID: "o1", Mode: "binat", Target: "10.0.10.5"}},
		sourceNat: []service.OpnsenseNatRule{{UUID: "s1", Target: "203.0.113.100", SNATMode: "one-to-one"}},
		aliases:   []service.OpnsenseAlias{{Name: "trusted", Addresses: []string{"10.0.10.0/24"}}},
		natSummary: &service.OpnsenseNatSummary{
			OutboundNatMode:  "disabled",
			PortForwardRules: []service.OpnsenseNatRule{{UUID: "n1"}},
			SourceNatRules:   []service.OpnsenseNatRule{{UUID: "s1"}},
		},
	}
	server := serverWithOpnsenseStub(stub)
	args := map[string]interface{}{"host": "fw.local", "api_key": "key1", "api_secret": "secret1"}

	if text, isErr := server.DispatchToolForTest(context.Background(), "opnsense_list_port_forward_rules", args); isErr {
		t.Fatalf("port forward rules: unexpected error: %s", text)
	} else if !strings.Contains(text, `"uuid": "n1"`) || !strings.Contains(text, `"destination": "10.0.40.0/24"`) {
		t.Errorf("port forward rules JSON = %s", text)
	}
	if text, isErr := server.DispatchToolForTest(context.Background(), "opnsense_list_one_to_one_rules", args); isErr {
		t.Fatalf("one-to-one rules: unexpected error: %s", text)
	} else if !strings.Contains(text, `"mode": "binat"`) {
		t.Errorf("one-to-one rules JSON = %s", text)
	}
	if text, isErr := server.DispatchToolForTest(context.Background(), "opnsense_list_source_nat_rules", args); isErr {
		t.Fatalf("source NAT rules: unexpected error: %s", text)
	} else if !strings.Contains(text, `"snat_mode": "one-to-one"`) {
		t.Errorf("source NAT rules JSON = %s", text)
	}
	if text, isErr := server.DispatchToolForTest(context.Background(), "opnsense_list_aliases", args); isErr {
		t.Fatalf("aliases: unexpected error: %s", text)
	} else if !strings.Contains(text, `"name": "trusted"`) {
		t.Errorf("aliases JSON = %s", text)
	}
	if text, isErr := server.DispatchToolForTest(context.Background(), "opnsense_get_nat", args); isErr {
		t.Fatalf("get nat: unexpected error: %s", text)
	} else if !strings.Contains(text, `"outbound_nat_mode": "disabled"`) {
		t.Errorf("get nat JSON = %s", text)
	} else if strings.Contains(text, "secret1") {
		t.Error("tool output must not echo the API secret")
	}
}

func TestDispatchOpnsenseNatReads_ServiceError(t *testing.T) {
	server := serverWithOpnsenseStub(&stubOpnsenseSvc{err: errors.New("boom")})
	text, isErr := server.DispatchToolForTest(context.Background(), "opnsense_get_nat", map[string]interface{}{
		"host": "fw.local", "api_key": "key1", "api_secret": "secret1",
	})
	if !isErr || !strings.Contains(text, "opnsense NAT posture request failed") || !strings.Contains(text, "boom") {
		t.Errorf("got (%q, %v)", text, isErr)
	}
}

func TestDispatchTopology(t *testing.T) {
	hermeticCreds(t)
	topo := &stubTopoSvc{report: &service.TopologyReport{
		Devices: []topology.DeviceReport{{Provider: "opnsense", Role: topology.RoleBridge}},
		Risk:    "none",
		Reason:  "one NAT owner",
	}}
	server := serverWithOmadaStub(&stubOmadaSvc{})
	server.topoSvc = topo
	text, isErr := server.DispatchToolForTest(context.Background(), "topology", map[string]interface{}{
		"omada_host":          "omada.local",
		"omada_client_id":     "cid-1",
		"omada_client_secret": "pw",
		"omada_site":          "HQ",
	})
	if isErr {
		t.Fatalf("unexpected error: %s", text)
	}
	if topo.calls != 1 {
		t.Fatalf("topology calls = %d, want 1", topo.calls)
	}
	if topo.opts.Omada == nil || topo.opts.Omada.Host != "omada.local" || topo.opts.Omada.Site != "HQ" || topo.opts.Opnsense != nil {
		t.Errorf("topology options = %+v", topo.opts)
	}
	if !strings.Contains(text, `"risk": "none"`) || !strings.Contains(text, `"provider": "opnsense"`) {
		t.Errorf("report JSON = %s", text)
	}
	if strings.Contains(text, "secret") {
		t.Error("tool output must not echo credentials")
	}
}

func TestDispatchTopology_SkipsUnconfiguredProvider(t *testing.T) {
	hermeticCreds(t)
	omada, opnsense := credEnvReaders()
	topo := &stubTopoSvc{}
	server := &Server{reader: &bytes.Buffer{}, writer: &bytes.Buffer{},
		checkSvc: service.NewCheckService(), topoSvc: topo,
		credEnv: omada, opnsenseCredEnv: opnsense}
	text, isErr := server.DispatchToolForTest(context.Background(), "topology", map[string]interface{}{
		"opnsense_host": "fw.local", "opnsense_api_key": "key1", "opnsense_api_secret": "secret1",
	})
	if isErr {
		t.Fatalf("unexpected error: %s", text)
	}
	if topo.calls != 1 || topo.opts.Opnsense == nil || topo.opts.Omada != nil {
		t.Errorf("options = %+v (omada must be skipped)", topo.opts)
	}
	_ = text
}

func TestDispatchTopology_NoProviders(t *testing.T) {
	hermeticCreds(t)
	omada, opnsense := credEnvReaders()
	server := &Server{reader: &bytes.Buffer{}, writer: &bytes.Buffer{},
		checkSvc: service.NewCheckService(), topoSvc: &stubTopoSvc{},
		credEnv: omada, opnsenseCredEnv: opnsense}
	text, isErr := server.DispatchToolForTest(context.Background(), "topology", map[string]interface{}{})
	if !isErr || !strings.Contains(text, "at least one provider") {
		t.Errorf("got (%q, %v)", text, isErr)
	}
}

func TestDispatchTopology_ReportError(t *testing.T) {
	hermeticCreds(t)
	omada, opnsense := credEnvReaders()
	server := &Server{reader: &bytes.Buffer{}, writer: &bytes.Buffer{},
		checkSvc: service.NewCheckService(),
		topoSvc:  &stubTopoSvc{err: errors.New("fetch failed")},
		credEnv:  omada, opnsenseCredEnv: opnsense}
	text, isErr := server.DispatchToolForTest(context.Background(), "topology", map[string]interface{}{
		"opnsense_host": "fw.local", "opnsense_api_key": "key1", "opnsense_api_secret": "secret1",
	})
	if !isErr || !strings.Contains(text, "topology report failed") || !strings.Contains(text, "fetch failed") {
		t.Errorf("got (%q, %v)", text, isErr)
	}
}

// fwOnlyOmadaSvc succeeds at ALG and fails at firewall settings so the
// get_nat_settings dispatch test can exercise the second (firewall) error
// branch, which a plain err stub cannot reach.
type fwOnlyOmadaSvc struct {
	stubOmadaSvc
}

func (s *fwOnlyOmadaSvc) GetFirewallSettings(_ context.Context, opts service.OmadaOptions) (*service.OmadaFirewallSettings, error) {
	s.calls++
	s.lastOpts = opts
	return nil, errors.New("firewall endpoint missing")
}

func TestDispatchOmadaNatReads_Errors(t *testing.T) {
	hermeticCreds(t)
	args := map[string]interface{}{"host": "omada.local", "client_id": "cid-1", "client_secret": "pw"}

	cases := []struct {
		tool, want string
	}{
		{"omada_list_port_forwardings", "omada port forwardings request failed"},
		{"omada_list_one_to_one_nat", "omada one-to-one NAT request failed"},
		{"omada_nat_facts", "omada nat facts request failed"},
		{"omada_list_switch_ports", "omada switch ports request failed"},
		{"omada_list_lan_profiles", "omada lan profiles request failed"},
		{"omada_get_uplink_info", "omada uplink info request failed"},
	}
	for _, tc := range cases {
		t.Run(tc.tool, func(t *testing.T) {
			server := serverWithOmadaStub(&stubOmadaSvc{err: errors.New("controller down")})
			args := map[string]interface{}{"host": "omada.local", "client_id": "cid-1", "client_secret": "pw"}
			if tc.tool == "omada_get_uplink_info" {
				args["device_mac"] = "aa:bb:cc:dd:ee:00"
			}
			text, isErr := server.DispatchToolForTest(context.Background(), tc.tool, args)
			if !isErr || !strings.Contains(text, tc.want) || !strings.Contains(text, "controller down") {
				t.Errorf("got (%q, %v), want %q", text, isErr, tc.want)
			}
		})
	}

	// ALG failure is reported by the first read.
	t.Run("get_nat_settings_alg_error", func(t *testing.T) {
		server := serverWithOmadaStub(&stubOmadaSvc{err: errors.New("alg down")})
		text, isErr := server.DispatchToolForTest(context.Background(), "omada_get_nat_settings", args)
		if !isErr || !strings.Contains(text, "omada ALG settings request failed") {
			t.Errorf("got (%q, %v)", text, isErr)
		}
	})

	// Firewall failure is reported only when ALG succeeds.
	t.Run("get_nat_settings_firewall_error", func(t *testing.T) {
		omadaEnv, opnsenseEnv := credEnvReaders()
		server := &Server{reader: &bytes.Buffer{}, writer: &bytes.Buffer{},
			checkSvc: service.NewCheckService(),
			omadaSvc: &fwOnlyOmadaSvc{stubOmadaSvc{alg: &service.OmadaALGSettings{}}},
			topoSvc:  &stubTopoSvc{},
			credEnv:  omadaEnv, opnsenseCredEnv: opnsenseEnv}
		text, isErr := server.DispatchToolForTest(context.Background(), "omada_get_nat_settings", args)
		if !isErr || !strings.Contains(text, "omada firewall settings request failed") ||
			!strings.Contains(text, "firewall endpoint missing") {
			t.Errorf("got (%q, %v)", text, isErr)
		}
	})
}

func TestDispatchOpnsenseNatReads_Errors(t *testing.T) {
	hermeticCreds(t)
	args := map[string]interface{}{"host": "fw.local", "api_key": "key1", "api_secret": "secret1"}

	cases := []struct {
		tool, want string
	}{
		{"opnsense_list_port_forward_rules", "opnsense port forward rules request failed"},
		{"opnsense_list_one_to_one_rules", "opnsense one-to-one rules request failed"},
		{"opnsense_list_source_nat_rules", "opnsense source NAT rules request failed"},
		{"opnsense_list_aliases", "opnsense aliases request failed"},
	}
	for _, tc := range cases {
		t.Run(tc.tool, func(t *testing.T) {
			server := serverWithOpnsenseStub(&stubOpnsenseSvc{err: errors.New("controller down")})
			text, isErr := server.DispatchToolForTest(context.Background(), tc.tool, args)
			if !isErr || !strings.Contains(text, tc.want) || !strings.Contains(text, "controller down") {
				t.Errorf("got (%q, %v), want %q", text, isErr, tc.want)
			}
		})
	}
}

// A host present without credentials must fail the topology call with the
// options-builder message, not silently skip the provider (a partial picture
// would mislead the double-NAT verdict).
func TestDispatchTopology_MissingCredentials(t *testing.T) {
	hermeticCreds(t)
	omada, opnsense := credEnvReaders()
	server := &Server{reader: &bytes.Buffer{}, writer: &bytes.Buffer{},
		checkSvc: service.NewCheckService(), topoSvc: &stubTopoSvc{},
		credEnv: omada, opnsenseCredEnv: opnsense}

	text, isErr := server.DispatchToolForTest(context.Background(), "topology", map[string]interface{}{
		"omada_host": "omada.local",
	})
	if !isErr || !strings.Contains(text, "client_id and client_secret parameters are required") {
		t.Errorf("omada: got (%q, %v), want missing-credential message", text, isErr)
	}

	text, isErr = server.DispatchToolForTest(context.Background(), "topology", map[string]interface{}{
		"opnsense_host": "fw.local",
	})
	if !isErr || !strings.Contains(text, "api_key and api_secret parameters are required") {
		t.Errorf("opnsense: got (%q, %v), want missing-credential message", text, isErr)
	}
}

// Every NAT read tool must reject a call that carries no host with the
// options-builder message, before any provider call happens.
func TestDispatchNatReads_MissingHost(t *testing.T) {
	hermeticCreds(t)

	omadaTools := []string{
		"omada_list_port_forwardings",
		"omada_list_one_to_one_nat",
		"omada_get_nat_settings",
		"omada_nat_facts",
		"omada_get_uplink_info",
		"omada_list_switch_ports",
		"omada_list_lan_profiles",
		"omada_list_gateway_dhcp_users",
		"omada_get_client_topology",
		"omada_dhcp_path",
		"omada_get_dhcp_server_info",
		"omada_get_dhcp_snoop_status",
		"omada_list_dhcp_snoops",
		"omada_list_lan_multicasts",
		"omada_plan_port",
		"omada_apply_port_profile",
		"omada_list_ssids",
		"omada_plan_ssid",
		"omada_apply_ssid",
		"omada_get_client_reservation",
		"omada_plan_client_reservation",
		"omada_apply_client_reservation",
	}
	for _, tool := range omadaTools {
		t.Run(tool, func(t *testing.T) {
			server := serverWithOmadaStub(&stubOmadaSvc{})
			text, isErr := server.DispatchToolForTest(context.Background(), tool, map[string]interface{}{})
			if !isErr || !strings.Contains(text, "host parameter is required") {
				t.Errorf("got (%q, %v), want host-parameter error", text, isErr)
			}
		})
	}

	opnsenseTools := []string{
		"opnsense_list_port_forward_rules",
		"opnsense_list_one_to_one_rules",
		"opnsense_list_source_nat_rules",
		"opnsense_list_aliases",
		"opnsense_get_nat",
		"opnsense_get_firewall_rule",
		"opnsense_list_services",
		"opnsense_list_gateways",
		"opnsense_list_bridges",
		"opnsense_list_interface_settings",
		"opnsense_get_dnsmasq_settings",
		"opnsense_get_unbound_settings",
		"opnsense_list_unbound_overrides",
		"opnsense_get_unbound_status",
		"opnsense_get_pf_statistics",
		"opnsense_list_kernel_routes",
		"opnsense_list_wireguard_servers",
		"opnsense_list_wireguard_clients",
		"opnsense_get_wireguard_status",
		"opnsense_inventory",
		"opnsense_list_vlans",
		"opnsense_plan_vlan",
		"opnsense_apply_vlan",
		"opnsense_plan_filter",
		"opnsense_apply_filter",
		"opnsense_plan_unbound_override",
		"opnsense_apply_unbound_override",
		"opnsense_plan_dhcp",
		"opnsense_apply_dhcp",
	}
	for _, tool := range opnsenseTools {
		t.Run(tool, func(t *testing.T) {
			server := serverWithOpnsenseStub(&stubOpnsenseSvc{})
			text, isErr := server.DispatchToolForTest(context.Background(), tool, map[string]interface{}{})
			if !isErr || !strings.Contains(text, "host parameter is required") {
				t.Errorf("got (%q, %v), want host-parameter error", text, isErr)
			}
		})
	}
}

// TestVerifyIsolation_NoSpecCIDRRejected pins the MCP entry point of #189:
// without a spec_file, a CIDR target is rejected explicitly — a ping usage
// error must never masquerade as confirmed isolation.
func TestVerifyIsolation_NoSpecCIDRRejected(t *testing.T) {
	server := newTestServer()
	text, isErr := server.DispatchToolForTest(context.Background(), "verify_isolation",
		map[string]interface{}{"from": "lan", "to": "10.0.60.0/24"})
	if !isErr {
		t.Fatalf("expected an explicit error for a CIDR target, got: %s", text)
	}
	if !strings.Contains(text, "10.0.60.0/24") || !strings.Contains(text, "single host") {
		t.Errorf("error should explain the unsupported form, got: %s", text)
	}
}

// TestDispatchOmadaNatPlanApplyHold pins the MCP surface of the Omada NAT
// HOLD (#139): plan and apply both return a structured refusal carrying
// the write-surface explanation — never an error, never a mutation.
func TestDispatchOmadaNatPlanApplyHold(t *testing.T) {
	hermeticCreds(t)
	server := serverWithOmadaStub(&stubOmadaSvc{})
	args := map[string]interface{}{"host": "omada.local", "client_id": "cid-1", "client_secret": "pw", "operation": "port_forward"}

	text, isErr := server.DispatchToolForTest(context.Background(), "omada_plan_nat", args)
	if isErr {
		t.Fatalf("plan hold must be a structured refusal, got error: %s", text)
	}
	if !strings.Contains(text, "refused") {
		t.Errorf("plan outcome should be refused, got: %s", text)
	}

	text, isErr = server.DispatchToolForTest(context.Background(), "omada_apply_nat", args)
	if isErr {
		t.Fatalf("apply hold must be a structured refusal, got error: %s", text)
	}
	if !strings.Contains(text, "refused") {
		t.Errorf("apply outcome should be refused, got: %s", text)
	}

	// Validation errors are actionable errors, not refusals.
	badArgs := map[string]interface{}{"host": "omada.local", "client_id": "cid-1", "client_secret": "pw", "operation": "source_nat"}
	if text, isErr := server.DispatchToolForTest(context.Background(), "omada_plan_nat", badArgs); !isErr || !strings.Contains(text, "one_to_one") {
		t.Errorf("source_nat must be rejected for omada, got (%q, %v)", text, isErr)
	}
}

// stubPlaybookSvc pins the composed playbook surface for dispatch tests.
type stubPlaybookSvc struct {
	plan  *service.PortForwardPlan
	apply *service.PortForwardPlan
	err   error
}

func (s *stubPlaybookSvc) PlanPortForward(_ context.Context, _ service.PlaybookOptions, _ service.PortForwardRequest) (*service.PortForwardPlan, error) {
	if s.err != nil {
		return nil, s.err
	}
	return s.plan, nil
}

func (s *stubPlaybookSvc) ApplyPortForward(_ context.Context, _ service.PlaybookOptions, _ service.PortForwardRequest, _ bool) (*service.PortForwardPlan, error) {
	if s.err != nil {
		return nil, s.err
	}
	return s.apply, nil
}

func serverWithPlaybookStub(stub *stubPlaybookSvc) *Server {
	omada, opnsense := credEnvReaders()
	return &Server{
		reader:          &bytes.Buffer{},
		writer:          &bytes.Buffer{},
		checkSvc:        service.NewCheckService(),
		omadaSvc:        &stubOmadaSvc{},
		topoSvc:         &stubTopoSvc{},
		playbookSvc:     stub,
		credEnv:         omada,
		opnsenseCredEnv: opnsense,
	}
}

// TestDispatchPortForwardPlaybook pins the MCP surface of the composed
// playbook (#140): plan and apply dispatch through the composed surface
// with validation and the provider-credential composition.
func TestDispatchPortForwardPlaybook(t *testing.T) {
	hermeticCreds(t)
	server := serverWithPlaybookStub(&stubPlaybookSvc{
		plan:  &service.PortForwardPlan{Provider: "opnsense", Decision: "nat_owner", Outcome: "would_create"},
		apply: &service.PortForwardPlan{Provider: "opnsense", Decision: "nat_owner", Outcome: "created"},
	})

	text, isErr := server.DispatchToolForTest(context.Background(), "plan_port_forward", map[string]interface{}{
		"opnsense_host": "firewall.example", "opnsense_api_key": "k", "opnsense_api_secret": "s",
		"external_port": "443", "target": "10.0.40.10", "protocol": "tcp",
	})
	if isErr {
		t.Fatalf("plan dispatch: %s", text)
	}
	if !strings.Contains(text, "nat_owner") || !strings.Contains(text, "opnsense") {
		t.Errorf("plan should carry the routing decision, got: %s", text)
	}

	text, isErr = server.DispatchToolForTest(context.Background(), "apply_port_forward", map[string]interface{}{
		"opnsense_host": "firewall.example", "opnsense_api_key": "k", "opnsense_api_secret": "s",
		"external_port": "443", "target": "10.0.40.10", "dry_run": true,
	})
	if isErr {
		t.Fatalf("apply dispatch: %s", text)
	}
	if !strings.Contains(text, "created") {
		t.Errorf("apply should carry the delegated outcome, got: %s", text)
	}

	// Validation: missing target is an actionable error.
	if text, isErr := server.DispatchToolForTest(context.Background(), "plan_port_forward", map[string]interface{}{
		"opnsense_host": "firewall.example", "opnsense_api_key": "k", "opnsense_api_secret": "s", "external_port": "443",
	}); !isErr || !strings.Contains(text, "target") {
		t.Errorf("missing target must be an actionable error, got (%q, %v)", text, isErr)
	}

	// At least one provider must be configured.
	if text, isErr := server.DispatchToolForTest(context.Background(), "plan_port_forward", map[string]interface{}{
		"external_port": "443", "target": "10.0.40.10",
	}); !isErr || !strings.Contains(text, "at least one provider") {
		t.Errorf("no providers must be an actionable error, got (%q, %v)", text, isErr)
	}
}

func TestOpnsenseAliasDetailsPrivacy(t *testing.T) {
	t.Setenv("NYX_MCP_ALLOW_FIREWALL_DETAILS", "")
	stub := &stubOpnsenseSvc{aliases: []service.OpnsenseAlias{{Name: "trusted", Addresses: []string{"192.0.2.10"}}}}
	server := serverWithOpnsenseStub(stub)
	args := map[string]interface{}{"host": "fw.example", "api_key": "fixture-key", "api_secret": "fixture-secret"}
	text, failed := server.DispatchToolForTest(t.Context(), "opnsense_list_aliases", args)
	if failed || strings.Contains(text, "192.0.2.10") {
		t.Fatalf("default response %s", text)
	}
	args["include_firewall_details"] = true
	if _, failed := server.DispatchToolForTest(t.Context(), "opnsense_list_aliases", args); !failed {
		t.Fatal("missing operator gate")
	}
	t.Setenv("NYX_MCP_ALLOW_FIREWALL_DETAILS", "true")
	text, failed = server.DispatchToolForTest(t.Context(), "opnsense_list_aliases", args)
	if failed || !strings.Contains(text, "192.0.2.10") || !strings.Contains(text, `"untrusted_data": true`) {
		t.Fatalf("detailed response %s", text)
	}
}

func (s *stubOmadaSvc) ListEventLogs(_ context.Context, _ service.OmadaOptions, _ service.OmadaEventLogQuery) (service.OmadaEventLogPage, error) {
	var page service.OmadaEventLogPage
	if err := json.Unmarshal([]byte(`{"totalRows":2,"data":[{"id":"private-id","key":"private-key","module":"System","content":"Client connected from 10.0.10.123"},{"module":"private-module","content":"untrusted\u001b[2J test\u202etext"}]}`), &page); err != nil {
		return page, err
	}
	return page, s.err
}

func TestDispatchOmadaListLogs(t *testing.T) {
	stub := &stubOmadaSvc{}
	server := serverWithOmadaStub(stub)
	args := map[string]interface{}{
		"host": "controller.example", "client_id": "fixture-client", "client_secret": "fixture-secret", "since": "30d",
	}
	text, failed := server.DispatchToolForTest(t.Context(), "omada_list_logs", args)
	if failed || !strings.Contains(text, `"totalRows": 2`) || !strings.Contains(text, `"module": "Other"`) || strings.Contains(text, `"content"`) || strings.Contains(text, "private-") {
		t.Fatalf("event log metadata = %q (failed=%v)", text, failed)
	}
	args["include_content"] = true
	t.Setenv("NYX_MCP_ALLOW_OMADA_LOG_CONTENT", "")
	text, failed = server.DispatchToolForTest(t.Context(), "omada_list_logs", args)
	if failed || strings.Contains(text, `"content"`) {
		t.Fatalf("event log without operator opt-in = %q (failed=%v)", text, failed)
	}
	t.Setenv("NYX_MCP_ALLOW_OMADA_LOG_CONTENT", "true")
	text, failed = server.DispatchToolForTest(t.Context(), "omada_list_logs", args)
	if failed || !strings.Contains(text, "Client connected from") || strings.Contains(text, "10.0.10.123") || strings.Contains(text, "private-") || !strings.Contains(text, "untrusted [2J test text") {
		t.Fatalf("redacted event log text = %q (failed=%v)", text, failed)
	}
}

func TestDispatchTopology_FingerprintAndDetailGate(t *testing.T) {
	opnsenseArgs := func(extra map[string]interface{}) map[string]interface{} {
		args := map[string]interface{}{"opnsense_host": "fw.local", "opnsense_api_key": "key1", "opnsense_api_secret": "secret1"}
		for k, v := range extra {
			args[k] = v
		}
		return args
	}
	for _, tc := range []struct {
		name                        string
		allow                       string
		args                        map[string]interface{}
		wantErr                     bool
		fingerprint, detail, matrix bool
	}{
		{name: "default", args: opnsenseArgs(nil)},
		{name: "fingerprint needs no opt-in", args: opnsenseArgs(map[string]interface{}{"fingerprint": true}), fingerprint: true},
		{name: "matrix needs no opt-in and implies fingerprint", args: opnsenseArgs(map[string]interface{}{"matrix": true}), fingerprint: true, matrix: true},
		{name: "detail refused without opt-in", args: opnsenseArgs(map[string]interface{}{"include_detail": true}), wantErr: true},
		{name: "detail with opt-in implies fingerprint", allow: "true", args: opnsenseArgs(map[string]interface{}{"include_detail": true}), fingerprint: true, detail: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hermeticCreds(t)
			t.Setenv("NYX_MCP_ALLOW_TOPOLOGY_DETAILS", tc.allow)
			omada, opnsense := credEnvReaders()
			topo := &stubTopoSvc{}
			server := &Server{reader: &bytes.Buffer{}, writer: &bytes.Buffer{},
				checkSvc: service.NewCheckService(), topoSvc: topo,
				credEnv: omada, opnsenseCredEnv: opnsense}
			text, isErr := server.DispatchToolForTest(context.Background(), "topology", tc.args)
			if tc.wantErr {
				if !isErr || !strings.Contains(text, "NYX_MCP_ALLOW_TOPOLOGY_DETAILS=true") || topo.calls != 0 {
					t.Fatalf("got (%q, %v), calls = %d; want opt-in refusal before any read", text, isErr, topo.calls)
				}
				return
			}
			if isErr {
				t.Fatalf("unexpected error: %s", text)
			}
			if topo.opts.Fingerprint != tc.fingerprint || topo.opts.Detail != tc.detail || topo.opts.Matrix != tc.matrix {
				t.Errorf("options fingerprint, detail, matrix = %t, %t, %t; want %t, %t, %t",
					topo.opts.Fingerprint, topo.opts.Detail, topo.opts.Matrix, tc.fingerprint, tc.detail, tc.matrix)
			}
			// Detail carries device-chosen hostnames, so it is marked untrusted.
			if wrapped := strings.Contains(text, `"untrusted_data": true`); wrapped != tc.detail {
				t.Errorf("untrusted_data wrapper present = %t, want %t: %s", wrapped, tc.detail, text)
			}
		})
	}
}

func TestDispatchRouterAdvertisements(t *testing.T) {
	server := serverWithOpnsenseStub(&stubOpnsenseSvc{})
	raw, failed := server.DispatchToolForTest(t.Context(), "opnsense_get_kea_status", map[string]any{"host": "firewall.example", "api_key": "fixture-key", "api_secret": "fixture-secret"})
	if failed || !strings.Contains(raw, "false") {
		t.Fatalf("Kea result %q, failed %t", raw, failed)
	}
	args := map[string]any{"host": "firewall.example", "api_key": "fixture-key", "api_secret": "fixture-secret"}
	for _, tc := range []struct {
		stub   *stubOpnsenseSvc
		want   string
		failed bool
	}{{&stubOpnsenseSvc{}, "disabled", false}, {&stubOpnsenseSvc{err: errors.New("unavailable")}, "unknown", true}} {
		got, failed := serverWithOpnsenseStub(tc.stub).DispatchToolForTest(t.Context(), "opnsense_list_router_advertisements", args)
		if failed != tc.failed || !strings.Contains(got, tc.want) {
			t.Fatalf("unexpected RADVD result %q, %t", got, failed)
		}
	}
}

func (s *stubOpnsenseSvc) GetKeaStatus(_ context.Context, opts service.OpnsenseOptions) (map[string]bool, error) {
	s.lastOpts = opts
	return map[string]bool{"running": false}, s.err
}

func TestVLANAssignmentArguments(t *testing.T) {
	for _, apply := range []bool{false, true} {
		schema := opnsenseVLANToolSchema(apply)
		if schema.Properties["address"].Type != "string" {
			t.Fatal("missing address property")
		}
	}
	req := vlanRequestFromArgs(map[string]any{"kind": "assignment", "address": "10.0.30.1/24", "tag": 30.0, "parent": "igb0", "description": "gaming"})
	if req.Address != "10.0.30.1/24" || req.Kind != "assignment" || req.Tag != 30 || req.Parent != "igb0" || req.Description != "gaming" {
		t.Fatal("assignment inputs did not reach the request")
	}
}

func TestFirewallSchemaRefusesDroppedSelectors(t *testing.T) {
	for _, args := range []map[string]any{{"destination_port": float64(53)}, {"destnation_port": "53"}, {"dry_run": "false"}} {
		if err := validateMutationArgs(args, opnsenseFilterToolSchema(true)); err == nil {
			t.Fatal("accepted a malformed selector")
		}
	}
}

func TestACLOrderRPC(t *testing.T) {
	hermeticCreds(t)
	stub := &stubOmadaSvc{}
	s := serverWithOmadaStub(stub)
	args := map[string]any{"host": "controller.example", "client_id": "fixture", "client_secret": "fixture", "site": "example", "scope": "eap", "expected": "dns,deny", "desired": "deny,dns"}
	for _, name := range []string{"omada_plan_acl_order", "omada_apply_acl_order"} {
		text, fail := s.DispatchToolForTest(t.Context(), name, args)
		if fail || !strings.Contains(text, `"scope": "eap"`) || !strings.Contains(text, `"dry_run": true`) {
			t.Fatalf("%s: %s", name, text)
		}
	}
	args["dry_run"] = false
	text, fail := s.DispatchToolForTest(t.Context(), "omada_apply_acl_order", args)
	if fail || !strings.Contains(text, `"dry_run": false`) {
		t.Fatal(text)
	}
	stub.err = errors.New("readback failed")
	if text, fail = s.DispatchToolForTest(t.Context(), "omada_apply_acl_order", args); !fail || !strings.Contains(text, "readback failed") {
		t.Fatal(text)
	}
	for _, test := range []struct {
		name string
		args map[string]any
		want string
	}{
		{"omada_plan_acl_order", map[string]any{}, "host"},
		{"omada_plan_acl_order", map[string]any{"unknown": true}, "unsupported"},
		{"opnsense_plan_filter", map[string]any{"source_port": 53}, "string"},
		{"opnsense_apply_filter", map[string]any{"dry_run": "false"}, "boolean"},
	} {
		if text, fail = s.DispatchToolForTest(t.Context(), test.name, test.args); !fail || !strings.Contains(text, test.want) {
			t.Errorf("%s: %s", test.name, text)
		}
	}
}

// #419 — an unreported counter must stay absent in MCP output, and a
// measured zero must stay visible.
func TestDispatchOmadaDHCPServerInfoUnknownVersusZero(t *testing.T) {
	zero := 0
	args := map[string]interface{}{"host": "omada.local", "client_id": "cid-1", "client_secret": "pw", "network_id": "n1"}
	for _, tc := range []struct {
		name string
		info *service.OmadaDHCPServerInfo
		want []string
		deny []string
	}{
		{"unknown", &service.OmadaDHCPServerInfo{NetworkID: "n1"}, []string{`"availability_known": false`}, []string{"available_ips"}},
		{"measured zero", &service.OmadaDHCPServerInfo{NetworkID: "n1", AvailabilityKnown: true, AvailableIPs: &zero}, []string{`"availability_known": true`, `"available_ips": 0`}, nil},
	} {
		text, isErr := serverWithOmadaStub(&stubOmadaSvc{dhcpInfo: tc.info}).DispatchToolForTest(context.Background(), "omada_get_dhcp_server_info", args)
		if isErr {
			t.Fatalf("%s: %s", tc.name, text)
		}
		for _, w := range tc.want {
			if !strings.Contains(text, w) {
				t.Errorf("%s: missing %q in %s", tc.name, w, text)
			}
		}
		for _, d := range tc.deny {
			if strings.Contains(text, d) {
				t.Errorf("%s: unexpected %q in %s", tc.name, d, text)
			}
		}
	}
}

func TestOmadaClientReservationTools(t *testing.T) {
	base := map[string]interface{}{"host": "https://controller.example", "client_id": "id", "client_secret": "s"}
	args := func(extra map[string]interface{}) map[string]interface{} {
		out := map[string]interface{}{}
		for k, v := range base {
			out[k] = v
		}
		for k, v := range extra {
			out[k] = v
		}
		return out
	}
	full := map[string]interface{}{"client_mac": "02:aa:bb:cc:dd:01", "network_id": "n2", "ip": "10.0.60.20"}

	stub := &stubOmadaSvc{}
	text, isErr := serverWithOmadaStub(stub).DispatchToolForTest(context.Background(), "omada_get_client_reservation", args(map[string]interface{}{"client_mac": "02:aa:bb:cc:dd:01"}))
	if isErr || !strings.Contains(text, `"state_token"`) || stub.lastClientMAC != "02:aa:bb:cc:dd:01" {
		t.Fatalf("get = (%q, %v)", text, isErr)
	}
	text, isErr = serverWithOmadaStub(stub).DispatchToolForTest(context.Background(), "omada_plan_client_reservation", args(full))
	if isErr || !strings.Contains(text, `"action": "create"`) && !strings.Contains(text, `"action":"create"`) {
		t.Fatalf("plan = (%q, %v)", text, isErr)
	}

	// Apply defaults to dry-run and carries expected_state through.
	withState := args(full)
	withState["expected_state"] = "tok"
	if _, isErr = serverWithOmadaStub(stub).DispatchToolForTest(context.Background(), "omada_apply_client_reservation", withState); isErr || !stub.lastDryRun || stub.lastReservationReq.ExpectedState != "tok" {
		t.Fatalf("apply must default to dry-run: dry=%v req=%+v err=%v", stub.lastDryRun, stub.lastReservationReq, isErr)
	}
	withState["dry_run"] = false
	if _, isErr = serverWithOmadaStub(stub).DispatchToolForTest(context.Background(), "omada_apply_client_reservation", withState); isErr || stub.lastDryRun {
		t.Fatalf("dry_run=false must reach the service: %v", stub.lastDryRun)
	}

	for _, tool := range []string{"omada_plan_client_reservation", "omada_apply_client_reservation"} {
		for _, missing := range []string{"client_mac", "network_id", "ip"} {
			a := args(full)
			delete(a, missing)
			if text, isErr := serverWithOmadaStub(&stubOmadaSvc{}).DispatchToolForTest(context.Background(), tool, a); !isErr || !strings.Contains(text, missing+" parameter is required") {
				t.Errorf("%s without %s = (%q, %v)", tool, missing, text, isErr)
			}
		}
	}
	if text, isErr := serverWithOmadaStub(&stubOmadaSvc{}).DispatchToolForTest(context.Background(), "omada_get_client_reservation", args(nil)); !isErr || !strings.Contains(text, "client_mac parameter is required") {
		t.Errorf("get without client_mac = (%q, %v)", text, isErr)
	}
	errStub := &stubOmadaSvc{err: errors.New("boom")}
	for tool, a := range map[string]map[string]interface{}{
		"omada_get_client_reservation":   args(map[string]interface{}{"client_mac": "02:aa:bb:cc:dd:01"}),
		"omada_plan_client_reservation":  args(full),
		"omada_apply_client_reservation": args(full),
	} {
		if text, isErr := serverWithOmadaStub(errStub).DispatchToolForTest(context.Background(), tool, a); !isErr || !strings.Contains(text, "boom") {
			t.Errorf("%s error path = (%q, %v)", tool, text, isErr)
		}
	}
}

// A required argument that the schema does not declare is unusable by any
// client that builds calls from tools/list (service_triage once declared
// "host" while requiring "target").
func TestToolSchemaRequiredArgsAreDeclared(t *testing.T) {
	server := newTestServer()
	server.handleInitialize(&jsonRPCRequest{ID: json.RawMessage(`1`)})
	list := server.handleToolsList(&jsonRPCRequest{ID: json.RawMessage(`2`)}).Result.(toolsListResult)
	for _, tl := range list.Tools {
		for _, req := range tl.InputSchema.Required {
			if _, ok := tl.InputSchema.Properties[req]; !ok {
				t.Errorf("tool %s requires %q but does not declare it in properties", tl.Name, req)
			}
		}
	}
}

func TestServiceTriageTool(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	t.Cleanup(ts.Close)
	_, portText, _ := net.SplitHostPort(strings.TrimPrefix(ts.URL, "http://"))
	port, _ := strconv.Atoi(portText)

	mock := &backends.MockBackend{
		PingResult:  &system.PingResult{Reachable: true},
		RouteResult: &system.Route{Device: "eth0", Gateway: "192.0.2.1", Destination: "127.0.0.0/8"},
	}
	server := &Server{reader: &bytes.Buffer{}, writer: &bytes.Buffer{}, checkSvc: &service.CheckService{Backend: mock}}
	text, isErr := server.DispatchToolForTest(context.Background(), "service_triage", map[string]interface{}{
		"target": "127.0.0.1", "port": float64(port), "scheme": "http", "health_path": "/healthz", "timeout_seconds": float64(2),
	})
	if isErr {
		t.Fatalf("triage failed: %s", text)
	}
	for _, want := range []string{`"status": "open"`, `"status_code": 200`, `"status": "reachable"`, `"not_attempted"`, `"observed_at"`} {
		if !strings.Contains(text, want) {
			t.Errorf("result missing %s:\n%s", want, text)
		}
	}

	for name, args := range map[string]map[string]interface{}{
		"no target":                 {"port": float64(80)},
		"no port":                   {"target": "127.0.0.1"},
		"hostname":                  {"target": "service.example", "port": float64(80)},
		"probe evidence needs spec": {"target": "127.0.0.1", "port": float64(80), "evidence_source": "lab"},
	} {
		if text, isErr := server.DispatchToolForTest(context.Background(), "service_triage", args); !isErr || text == "" {
			t.Errorf("%s must be rejected, got (%q, %v)", name, text, isErr)
		}
	}
}
