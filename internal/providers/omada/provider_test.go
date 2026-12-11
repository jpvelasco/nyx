package omadaprovider

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	omadabackend "github.com/jpvelasco/nyx/internal/backends/omada"
	providers "github.com/jpvelasco/nyx/internal/providers"
	"github.com/jpvelasco/nyx/internal/testutil"
)

// captureStderr runs f with os.Stderr redirected and returns what f wrote.
func captureStderr(t *testing.T, f func()) string {
	t.Helper()
	old := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stderr = w
	f()
	_ = w.Close()
	os.Stderr = old
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(r)
	return buf.String()
}

const infoJSON = `{"errorCode":0,"msg":"","result":{"controllerVer":"6.4.5.1","apiVer":"2.0","omadacId":"abc123","configured":true,"omadacCategory":"advanced"}}`

// threeNetworksJSON is the canned LAN network list for ApplyACL tests:
// n1 Trusted, n2 IoT, n3 Guest.
const threeNetworksJSON = `{"totalRows":3,"data":[{"id":"n1","name":"Trusted","gatewaySubnet":"10.0.10.1/24"},{"id":"n2","name":"IoT","gatewaySubnet":"10.0.20.1/24"},{"id":"n3","name":"Guest","gatewaySubnet":"10.0.30.1/24"}]}`

// TestParseAPIResponse tests parsing API response
func TestParseAPIResponse(t *testing.T) {
	jsonData := `{
		"networks": [
			{"name": "personal", "cidr": "10.0.0.0/24"}
		],
		"policies": [
			{"name": "personal-isolation", "from": "personal", "to": "gaming", "action": "deny"}
		]
	}`

	var response struct {
		Networks []struct {
			Name string `json:"name"`
			Cidr string `json:"cidr"`
		} `json:"networks"`
		Policies []struct {
			Name   string `json:"name"`
			From   string `json:"from"`
			To     string `json:"to"`
			Action string `json:"action"`
		} `json:"policies"`
	}

	if err := json.Unmarshal([]byte(jsonData), &response); err != nil {
		t.Fatalf("failed to unmarshal JSON: %v", err)
	}

	if len(response.Networks) == 0 {
		t.Error("expected at least one network")
	}

	if len(response.Policies) == 0 {
		t.Error("expected at least one policy")
	}
}

func writeEnvelope(w io.Writer, errorCode int, msg, result string) {
	testutil.WriteBody(w, `{"errorCode":`+strconv.Itoa(errorCode)+`,"msg":"`+msg+`","result":`+result+`}`)
}

func readReqBody(t *testing.T, r *http.Request) string {
	t.Helper()
	data, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatalf("reading request body: %v", err)
	}
	return string(data)
}

// omadaServer serves a canned Omada 6.x API for provider-level tests.
func omadaServer(t *testing.T, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/info" {
			testutil.WriteBody(w, infoJSON)
			return
		}
		h(w, r)
	}))
	t.Cleanup(ts.Close)
	return ts
}

func TestProviderIdentity(t *testing.T) {
	p := &OmadaProvider{}
	if p.Name() != "omada" {
		t.Errorf("Name() = %q, want omada", p.Name())
	}
	caps := p.Capabilities()
	if len(caps) != 7 || caps[0] != "info" || caps[1] != "import" || caps[2] != "check" || caps[3] != "inventory" || caps[4] != providers.NetworkMapCapability || caps[5] != providers.ClientLocationCapability || caps[6] != providers.PerformanceCapability {
		t.Errorf("Capabilities() = %v, want [info import check inventory network_map client_location path_performance]", caps)
	}
}

func TestProviderInfo(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		ts := omadaServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNotFound)
		}))
		p := &OmadaProvider{}
		info, err := p.Info(context.Background(), providers.ImportOptions{Host: ts.URL, SkipTLSVerify: true})
		if err != nil {
			t.Fatalf("Info: %v", err)
		}
		if info.Provider != "omada" || info.Version != "6.4.5.1" {
			t.Errorf("info = %+v", info)
		}
		if info.Extra["api_version"] != "2.0" || info.Extra["omada_cid"] != "abc123" {
			t.Errorf("extra = %v", info.Extra)
		}
	})

	t.Run("connect fails", func(t *testing.T) {
		p := &OmadaProvider{}
		_, err := p.Info(context.Background(), providers.ImportOptions{Host: "https://127.0.0.1:1"})
		if err == nil || !strings.Contains(err.Error(), "connecting to omada controller") {
			t.Errorf("error = %v, want connecting to omada controller", err)
		}
	})
}

func TestProviderImportSpec(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		ts := omadaServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/openapi/authorize/token":
				writeEnvelope(w, 0, "", `{"accessToken":"t1"}`)
			case "/openapi/v1/abc123/sites":
				writeEnvelope(w, 0, "", `{"totalRows":1,"data":[{"id":"s1","name":"HQ"}]}`)
			case "/openapi/v1/abc123/sites/s1/lan-networks":
				// Open API shape: nested dhcpSettingsVO, no origName.
				writeEnvelope(w, 0, "", `{"totalRows":1,"data":[
					{"id":"n1","name":"Trusted","vlan":10,"purpose":"interface","gatewaySubnet":"10.0.0.1/24","deviceMac":"aa:bb:cc:dd:ee:00","dhcpSettingsVO":{"enable":true}}
				]}`)
			case "/openapi/v1/abc123/sites/s1/acls/osw-acls":
				writeEnvelope(w, 0, "", `{"totalRows":1,"data":[
					{"id":"a1","description":"Deny IoT","status":true,"policy":0}
				]}`)
			case "/openapi/v1/abc123/sites/s1/acls/osg-acls":
				writeEnvelope(w, 0, "", `{"totalRows":0,"data":[]}`)
			case "/openapi/v1/abc123/sites/s1/networks/client":
				// Thin client rows (mac/name/type); the DHCP user list joins
				// back the IP and network name.
				writeEnvelope(w, 0, "", `{"totalRows":1,"data":[
					{"mac":"aa","name":"trusted-pc","type":"wired"}
				]}`)
			case "/openapi/v1/abc123/sites/s1/setting/service/dhcp/user-list":
				writeEnvelope(w, 0, "", `{"totalRows":1,"data":[
					{"ipAddress":"10.0.0.10","macAddress":"aa","name":"trusted-pc","netId":"n1","netName":"Trusted"}
				]}`)
			case "/openapi/v1/abc123/sites/s1/networks/devices":
				writeEnvelope(w, 0, "", `{"totalRows":0,"data":[]}`)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		p := &OmadaProvider{}
		res, err := p.ImportSpec(context.Background(), providers.ImportOptions{
			Host: ts.URL, ClientID: "admin", ClientSecret: "pw", Site: "hq", SkipTLSVerify: true,
		})
		if err != nil {
			t.Fatalf("ImportSpec: %v", err)
		}
		if res.NetworkCount != 1 || res.PolicyCount != 1 || res.ClientCount != 1 {
			t.Errorf("counts = %d/%d/%d, want 1/1/1", res.NetworkCount, res.PolicyCount, res.ClientCount)
		}
		if res.ProviderInfo.Version != "6.4.5.1" {
			t.Errorf("version = %q", res.ProviderInfo.Version)
		}
		if res.Spec == nil || len(res.Spec.Networks) != 1 {
			t.Fatalf("spec = %+v, want 1 network", res.Spec)
		}
	})

	t.Run("import error propagates", func(t *testing.T) {
		ts := omadaServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/openapi/authorize/token":
				writeEnvelope(w, -44106, "bad creds", "null")
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		p := &OmadaProvider{}
		_, err := p.ImportSpec(context.Background(), providers.ImportOptions{
			Host: ts.URL, ClientID: "admin", ClientSecret: "bad", SkipTLSVerify: true,
		})
		if err == nil || !strings.Contains(err.Error(), "token mint failed") {
			t.Errorf("error = %v, want token mint failed", err)
		}
	})
}

func TestProviderCheck(t *testing.T) {
	t.Run("success with empty networks", func(t *testing.T) {
		// A site with no networks yields a spec whose only assertion is the
		// always-added 8.8.8.8 route check (local routing table, hermetic).
		ts := omadaServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/openapi/authorize/token":
				writeEnvelope(w, 0, "", `{"accessToken":"t1"}`)
			case "/openapi/v1/abc123/sites":
				writeEnvelope(w, 0, "", `{"totalRows":1,"data":[{"id":"s1","name":"HQ"}]}`)
			case "/openapi/v1/abc123/sites/s1/lan-networks":
				writeEnvelope(w, 0, "", `{"totalRows":0,"data":[]}`)
			case "/openapi/v1/abc123/sites/s1/acls/osg-acls", "/openapi/v1/abc123/sites/s1/acls/osw-acls":
				writeEnvelope(w, 0, "", `{"totalRows":0,"data":[]}`)
			case "/openapi/v1/abc123/sites/s1/networks/client":
				writeEnvelope(w, 0, "", `{"totalRows":0,"data":[]}`)
			case "/openapi/v1/abc123/sites/s1/setting/service/dhcp/user-list":
				writeEnvelope(w, 0, "", `{"totalRows":0,"data":[]}`)
			case "/openapi/v1/abc123/sites/s1/networks/devices":
				writeEnvelope(w, 0, "", `{"totalRows":0,"data":[]}`)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		p := &OmadaProvider{}
		res, err := p.Check(context.Background(), providers.ImportOptions{
			Host: ts.URL, ClientID: "admin", ClientSecret: "pw", Site: "hq", SkipTLSVerify: true,
		})
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		if res.Report == nil {
			t.Fatal("Report is nil")
		}
	})

	t.Run("import fails", func(t *testing.T) {
		p := &OmadaProvider{}
		_, err := p.Check(context.Background(), providers.ImportOptions{Host: "https://127.0.0.1:1", ClientID: "a", ClientSecret: "b"})
		if err == nil {
			t.Error("expected import failure to propagate")
		}
	})
}

func TestProviderCheckACL(t *testing.T) {
	// Mock controller with one enabled drop rule "lan -> iot".
	newServer := func() (*httptest.Server, *OmadaProvider) {
		ts := omadaServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/openapi/authorize/token":
				writeEnvelope(w, 0, "", `{"accessToken":"t1"}`)
			case "/openapi/v1/abc123/sites":
				writeEnvelope(w, 0, "", `{"totalRows":1,"data":[{"id":"s1","name":"HQ"}]}`)
			case "/openapi/v1/abc123/sites/s1/lan-networks":
				writeEnvelope(w, 0, "", `{"totalRows":2,"data":[
					{"id":"n-lan","name":"lan","gatewaySubnet":"10.0.0.1/24"},
					{"id":"n-iot","name":"iot","gatewaySubnet":"10.0.1.1/24"}
				]}`)
			case "/openapi/v1/abc123/sites/s1/acls/osg-acls":
				writeEnvelope(w, 0, "", `{"totalRows":0,"data":[]}`)
			case "/openapi/v1/abc123/sites/s1/acls/osw-acls":
				writeEnvelope(w, 0, "", `{"totalRows":3,"data":[
					{"id":"a3","description":"other","status":true,"policy":0},
					{"id":"a1","description":"Deny Lan to IoT","biDirectional":true,"status":true,"policy":0,"sourceType":"network","sourceIds":["n-lan"],"destinationType":"network","destinationIds":["n-iot"]},
					{"id":"a2","description":"Disabled rule","status":false,"policy":0,"sourceType":"network","sourceIds":["n-lan"],"destinationType":"network","destinationIds":["n-iot"]}
				]}`)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		return ts, &OmadaProvider{}
	}

	// The site is addressed by display name; the ACL endpoints are keyed by
	// site ID — resolution must happen inside CheckACL.
	opts := func(ts *httptest.Server) providers.ImportOptions {
		return providers.ImportOptions{Host: ts.URL, ClientID: "admin", ClientSecret: "pw", Site: "HQ", SkipTLSVerify: true}
	}

	t.Run("enforced and found", func(t *testing.T) {
		ts, p := newServer()
		res, err := p.CheckACL(context.Background(), providers.ACLCheckRequest{
			PolicyName: "p", From: "lan", To: "iot", Action: "deny", ExpectEnforced: true,
		}, opts(ts))
		if err != nil {
			t.Fatalf("CheckACL: %v", err)
		}
		if res.Status != "pass" {
			t.Errorf("status = %s, want pass (got summary %q)", res.Status, res.Summary)
		}
		if res.Observed["rule_count"] != 3 {
			t.Errorf("rule_count = %v, want 3", res.Observed["rule_count"])
		}
	})

	for _, tc := range []struct {
		name              string
		policy            string
		wantBidirectional bool
		wantStatus        string
	}{
		{"matching readback", "deny-lan-to-iot", true, "warn"},
		{"mismatched readback", "deny-lan-to-iot", false, "fail"},
		{"missing readback", "other", true, "warn"},
		{"missing named rule", "missing", true, "fail"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts, p := newServer()
			res, err := p.CheckACL(context.Background(), providers.ACLCheckRequest{
				PolicyName: tc.policy, From: "lan", To: "iot", Action: "deny", ExpectEnforced: true,
				ExpectBidirectional: &tc.wantBidirectional,
			}, opts(ts))
			if err != nil || string(res.Status) != tc.wantStatus {
				t.Fatalf("CheckACL = %v, %v; want %s", res, err, tc.wantStatus)
			}
		})
	}

	t.Run("enforced and not found", func(t *testing.T) {
		ts, p := newServer()
		res, err := p.CheckACL(context.Background(), providers.ACLCheckRequest{
			PolicyName: "p", From: "guest", To: "iot", Action: "deny", ExpectEnforced: true,
		}, opts(ts))
		if err != nil {
			t.Fatalf("CheckACL: %v", err)
		}
		if res.Status != "fail" || len(res.Violations) == 0 {
			t.Errorf("status = %s, violations = %v; want fail with violations", res.Status, res.Violations)
		}
	})

	t.Run("not enforced and not found", func(t *testing.T) {
		ts, p := newServer()
		res, err := p.CheckACL(context.Background(), providers.ACLCheckRequest{
			PolicyName: "p", From: "guest", To: "iot", Action: "deny", ExpectEnforced: false,
		}, opts(ts))
		if err != nil {
			t.Fatalf("CheckACL: %v", err)
		}
		if res.Status != "pass" {
			t.Errorf("status = %s, want pass", res.Status)
		}
	})

	t.Run("not enforced but found", func(t *testing.T) {
		ts, p := newServer()
		res, err := p.CheckACL(context.Background(), providers.ACLCheckRequest{
			PolicyName: "p", From: "lan", To: "iot", Action: "deny", ExpectEnforced: false,
		}, opts(ts))
		if err != nil {
			t.Fatalf("CheckACL: %v", err)
		}
		if res.Status != "fail" {
			t.Errorf("status = %s, want fail (enforced but expected not)", res.Status)
		}
	})

	t.Run("allow action matches accept policy", func(t *testing.T) {
		ts := omadaServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/openapi/authorize/token":
				writeEnvelope(w, 0, "", `{"accessToken":"t1"}`)
			case "/openapi/v1/abc123/sites":
				writeEnvelope(w, 0, "", `{"totalRows":1,"data":[{"id":"s1","name":"HQ"}]}`)
			case "/openapi/v1/abc123/sites/s1/lan-networks":
				writeEnvelope(w, 0, "", `{"totalRows":2,"data":[
					{"id":"n-lan","name":"LAN","gatewaySubnet":"10.0.0.1/24"},
					{"id":"n-iot","name":"IoT","gatewaySubnet":"10.0.1.1/24"}
				]}`)
			case "/openapi/v1/abc123/sites/s1/acls/osg-acls":
				writeEnvelope(w, 0, "", `{"totalRows":0,"data":[]}`)
			case "/openapi/v1/abc123/sites/s1/acls/osw-acls":
				writeEnvelope(w, 0, "", `{"totalRows":1,"data":[
					{"id":"a1","description":"Allow Web","status":true,"policy":1,"sourceType":"network","sourceIds":["n-lan"],"destinationType":"network","destinationIds":["n-iot"]}
				]}`)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		p := &OmadaProvider{}
		res, err := p.CheckACL(context.Background(), providers.ACLCheckRequest{
			PolicyName: "p", From: "lan", To: "iot", Action: "allow", ExpectEnforced: true,
		}, opts(ts))
		if err != nil {
			t.Fatalf("CheckACL: %v", err)
		}
		if res.Status != "pass" {
			t.Errorf("status = %s, want pass (case-insensitive match, accept==allow)", res.Status)
		}
	})

	t.Run("connect fails", func(t *testing.T) {
		p := &OmadaProvider{}
		res, err := p.CheckACL(context.Background(), providers.ACLCheckRequest{
			PolicyName: "p", From: "lan", To: "iot", Action: "deny", ExpectEnforced: true,
		}, providers.ImportOptions{Host: "https://127.0.0.1:1"})
		if err != nil {
			t.Fatalf("CheckACL: %v", err)
		}
		if res.Status != "error" {
			t.Errorf("status = %s, want error", res.Status)
		}
	})

	t.Run("login fails", func(t *testing.T) {
		ts := omadaServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/openapi/authorize/token" {
				writeEnvelope(w, -44106, "bad", "null")
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}))
		p := &OmadaProvider{}
		res, err := p.CheckACL(context.Background(), providers.ACLCheckRequest{
			PolicyName: "p", From: "lan", To: "iot", Action: "deny", ExpectEnforced: true,
		}, opts(ts))
		if err != nil {
			t.Fatalf("CheckACL: %v", err)
		}
		if res.Status != "error" {
			t.Errorf("status = %s, want error", res.Status)
		}
	})

	t.Run("acl fetch fails", func(t *testing.T) {
		ts := omadaServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/openapi/authorize/token":
				writeEnvelope(w, 0, "", `{"accessToken":"t1"}`)
			case "/openapi/v1/abc123/sites":
				writeEnvelope(w, 0, "", `{"totalRows":1,"data":[{"id":"s1","name":"HQ"}]}`)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		p := &OmadaProvider{}
		res, err := p.CheckACL(context.Background(), providers.ACLCheckRequest{
			PolicyName: "p", From: "lan", To: "iot", Action: "deny", ExpectEnforced: true,
		}, opts(ts))
		if err != nil {
			t.Fatalf("CheckACL: %v", err)
		}
		if res.Status != "error" {
			t.Errorf("status = %s, want error", res.Status)
		}
	})

	t.Run("site selection fails for unknown site", func(t *testing.T) {
		ts := omadaServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/openapi/authorize/token":
				writeEnvelope(w, 0, "", `{"accessToken":"t1"}`)
			case "/openapi/v1/abc123/sites":
				writeEnvelope(w, 0, "", `{"totalRows":1,"data":[{"id":"s1","name":"HQ"}]}`)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		p := &OmadaProvider{}
		res, err := p.CheckACL(context.Background(), providers.ACLCheckRequest{
			PolicyName: "p", From: "lan", To: "iot", Action: "deny", ExpectEnforced: true,
		}, providers.ImportOptions{Host: ts.URL, ClientID: "admin", ClientSecret: "pw", Site: "Branch", SkipTLSVerify: true})
		if err != nil {
			t.Fatalf("CheckACL: %v", err)
		}
		if res.Status != "error" {
			t.Errorf("status = %s, want error for unknown site", res.Status)
		}
	})

	t.Run("site fetch failure surfaces as error", func(t *testing.T) {
		ts := omadaServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/openapi/authorize/token":
				writeEnvelope(w, 0, "", `{"accessToken":"t1"}`)
			case "/openapi/v1/abc123/sites":
				w.WriteHeader(http.StatusInternalServerError)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		p := &OmadaProvider{}
		res, err := p.CheckACL(context.Background(), providers.ACLCheckRequest{
			PolicyName: "p", From: "lan", To: "iot", Action: "deny", ExpectEnforced: true,
		}, providers.ImportOptions{Host: ts.URL, ClientID: "admin", ClientSecret: "pw", Site: "HQ", SkipTLSVerify: true})
		if err != nil {
			t.Fatalf("CheckACL: %v", err)
		}
		if res.Status != "error" || !strings.Contains(res.Summary, "failed to fetch sites") {
			t.Errorf("status = %s, summary = %q; want error mentioning failed site fetch", res.Status, res.Summary)
		}
	})

	t.Run("gateway ACL fetch failure downgrades negative verdicts to warn", func(t *testing.T) {
		ts := omadaServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/openapi/authorize/token":
				writeEnvelope(w, 0, "", `{"accessToken":"t1"}`)
			case "/openapi/v1/abc123/sites":
				writeEnvelope(w, 0, "", `{"totalRows":1,"data":[{"id":"s1","name":"HQ"}]}`)
			case "/openapi/v1/abc123/sites/s1/lan-networks":
				writeEnvelope(w, 0, "", `{"totalRows":2,"data":[
					{"id":"n-lan","name":"lan","gatewaySubnet":"10.0.0.1/24"},
					{"id":"n-iot","name":"iot","gatewaySubnet":"10.0.1.1/24"}
				]}`)
			case "/openapi/v1/abc123/sites/s1/acls/osg-acls":
				w.WriteHeader(http.StatusNotFound)
				return
			case "/openapi/v1/abc123/sites/s1/acls/osw-acls":
				writeEnvelope(w, 0, "", `{"totalRows":1,"data":[
					{"id":"a1","description":"Deny Lan to IoT","status":true,"policy":0,"sourceType":"network","sourceIds":["n-lan"],"destinationType":"network","destinationIds":["n-iot"]}
				]}`)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		p := &OmadaProvider{}
		// Found in switch ACLs: definitive pass even without gateway data.
		res, err := p.CheckACL(context.Background(), providers.ACLCheckRequest{
			PolicyName: "p", From: "lan", To: "iot", Action: "deny", ExpectEnforced: true,
		}, opts(ts))
		if err != nil {
			t.Fatalf("CheckACL: %v", err)
		}
		if res.Status != "pass" {
			t.Errorf("status = %s, want pass (found in switch ACLs)", res.Status)
		}
		// Not found: a gateway-scoped rule could flip this — warn, not fail.
		res, err = p.CheckACL(context.Background(), providers.ACLCheckRequest{
			PolicyName: "p", From: "guest", To: "iot", Action: "deny", ExpectEnforced: true,
		}, opts(ts))
		if err != nil {
			t.Fatalf("CheckACL: %v", err)
		}
		if res.Status != "warn" {
			t.Errorf("status = %s, want warn (gateway ACLs unverified)", res.Status)
		}
		if !strings.Contains(res.Summary, "gateway ACLs unverified") {
			t.Errorf("summary = %q, want mention of unverified gateway ACLs", res.Summary)
		}
		foundEvidence := false
		for _, e := range res.Evidence {
			if strings.Contains(e, "gateway ACL rules could not be fetched") {
				foundEvidence = true
				break
			}
		}
		if !foundEvidence {
			t.Errorf("evidence = %v, want gateway fetch error surfaced", res.Evidence)
		}
	})
}

func TestProviderCheckACL_PerScopePaths(t *testing.T) {
	// The Open API read paths carry no scope capability flags (no
	// aclDisable): a stored gateway rule is a match in its own scope and
	// passes as enforced; a not-enforced expectation still fails when the
	// rule is present.
	ts := omadaServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/openapi/authorize/token":
			writeEnvelope(w, 0, "", `{"accessToken":"t1"}`)
		case "/openapi/v1/abc123/sites":
			writeEnvelope(w, 0, "", `{"totalRows":1,"data":[{"id":"s1","name":"HQ"}]}`)
		case "/openapi/v1/abc123/sites/s1/lan-networks":
			writeEnvelope(w, 0, "", `{"totalRows":2,"data":[
				{"id":"n1","name":"Trusted","gatewaySubnet":"10.0.0.1/24"},
				{"id":"n2","name":"IoT","gatewaySubnet":"10.0.1.1/24"}
			]}`)
		case "/openapi/v1/abc123/sites/s1/acls/osg-acls":
			writeEnvelope(w, 0, "", `{"totalRows":1,"data":[
				{"id":"g1","description":"Trusted Deny","status":true,"policy":0,"sourceType":"network","sourceIds":["n1"],"destinationType":"network","destinationIds":["n2"]}
			]}`)
		case "/openapi/v1/abc123/sites/s1/acls/osw-acls":
			writeEnvelope(w, 0, "", `{"totalRows":1,"data":[
				{"id":"s1r","description":"IoT Deny","status":true,"policy":0,"sourceType":"network","sourceIds":["n2"],"destinationType":"network","destinationIds":["n1"]}
			]}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	p := &OmadaProvider{}
	opts := providers.ImportOptions{Host: ts.URL, ClientID: "admin", ClientSecret: "pw", Site: "HQ", SkipTLSVerify: true}

	t.Run("gateway rule passes as enforced", func(t *testing.T) {
		res, err := p.CheckACL(context.Background(), providers.ACLCheckRequest{
			PolicyName: "trusted-deny", From: "trusted", To: "iot", Action: "deny", ExpectEnforced: true,
		}, opts)
		if err != nil {
			t.Fatalf("CheckACL: %v", err)
		}
		if res.Status != "pass" {
			t.Errorf("status = %s (summary %q), want pass", res.Status, res.Summary)
		}
		if res.Observed["scope"] != "gateway" {
			t.Errorf("observed = %v, want scope gateway", res.Observed)
		}
		if res.Observed["rule_count"] != 2 {
			t.Errorf("rule_count = %v, want 2 (both scopes)", res.Observed["rule_count"])
		}
	})

	t.Run("switch rule passes as enforced", func(t *testing.T) {
		res, err := p.CheckACL(context.Background(), providers.ACLCheckRequest{
			PolicyName: "iot-deny", From: "iot", To: "trusted", Action: "deny", ExpectEnforced: true,
		}, opts)
		if err != nil {
			t.Fatalf("CheckACL: %v", err)
		}
		if res.Status != "pass" {
			t.Errorf("status = %s (summary %q), want pass", res.Status, res.Summary)
		}
		if res.Observed["scope"] != "switch" {
			t.Errorf("observed = %v, want scope switch", res.Observed)
		}
	})

	t.Run("not-enforced expectation fails when the rule is present", func(t *testing.T) {
		res, err := p.CheckACL(context.Background(), providers.ACLCheckRequest{
			PolicyName: "missing", From: "trusted", To: "iot", Action: "deny", ExpectEnforced: false,
		}, opts)
		if err != nil {
			t.Fatalf("CheckACL: %v", err)
		}
		// "trusted→iot deny" matches the gateway rule: the policy IS
		// present, so a not-enforced expectation fails.
		if res.Status != "fail" {
			t.Errorf("status = %s, want fail (rule present but not expected)", res.Status)
		}
	})
}

func TestProviderInventory(t *testing.T) {
	ts := omadaServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/openapi/authorize/token":
			writeEnvelope(w, 0, "", `{"accessToken":"t1"}`)
		case "/openapi/v1/abc123/sites":
			writeEnvelope(w, 0, "", `{"totalRows":2,"data":[{"id":"s1","name":"HQ"},{"id":"s2","name":"Branch"}]}`)
		case "/openapi/v1/abc123/sites/s1/lan-networks":
			// Open API shape: nested dhcpSettingsVO, no origName.
			writeEnvelope(w, 0, "", `{"totalRows":2,"data":[
				{"id":"n1","name":"Trusted","vlan":10,"purpose":"interface","gatewaySubnet":"10.0.0.1/24","deviceMac":"aa:bb:cc:dd:ee:00","dhcpSettingsVO":{"enable":true}},
				{"id":"n2","name":"IoT","vlan":20,"purpose":"interface","gatewaySubnet":"10.0.1.1/24","deviceMac":"aa:bb:cc:dd:ee:00","dhcpSettingsVO":{"enable":false}}
			]}`)
		case "/openapi/v1/abc123/sites/s1/grid/devices/upgradeable":
			writeEnvelope(w, 0, "", `{"totalRows":0,"data":[]}`)
		case "/openapi/v1/abc123/sites/s1/networks/devices":
			writeEnvelope(w, 0, "", `{"totalRows":2,"data":[
				{"id":"d1","name":"GW-CORE","model":"GW-CORE","type":"gateway","mac":"aa:bb:cc:dd:ee:00","ip":"10.0.0.254","firmwareVersion":"2.2.3","needUpgrade":true},
				{"id":"d2","name":"SW-2428P","model":"SW-2428P","type":"switch","mac":"aa:bb:cc:dd:ee:01","ip":"10.0.0.253"}
			]}`)
		case "/openapi/v1/abc123/sites/s1/acls/osg-acls":
			writeEnvelope(w, 0, "", `{"totalRows":1,"data":[{"id":"g1","description":"Trusted Deny","status":true,"policy":0}]}`)
		case "/openapi/v1/abc123/sites/s1/acls/osw-acls":
			writeEnvelope(w, 0, "", `{"totalRows":0,"data":[]}`)
		case "/openapi/v1/abc123/sites/s1/networks/client":
			// Thin client rows; the DHCP user list joins back IP + network.
			writeEnvelope(w, 0, "", `{"totalRows":2,"data":[
				{"mac":"aa","name":"trusted-pc","type":"wired"},
				{"mac":"bb","name":"iot-pc","type":"wired"}
			]}`)
		case "/openapi/v1/abc123/sites/s1/setting/service/dhcp/user-list":
			writeEnvelope(w, 0, "", `{"totalRows":2,"data":[
				{"ipAddress":"10.0.0.50","macAddress":"aa","name":"trusted-pc","netId":"n1","netName":"Trusted"},
				{"ipAddress":"10.0.1.51","macAddress":"bb","name":"iot-pc","netId":"n2","netName":"IoT"}
			]}`)
		case "/openapi/v1/abc123/sites/s1/setting/service/mdns":
			writeEnvelope(w, -1600, "", `null`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	p := &OmadaProvider{}
	res, err := p.Inventory(context.Background(), providers.ImportOptions{
		Host: ts.URL, ClientID: "admin", ClientSecret: "pw", Site: "hq", SkipTLSVerify: true,
	})
	if err != nil {
		t.Fatalf("Inventory: %v", err)
	}
	if res.Site != "HQ" || res.ClientCount != 2 {
		t.Errorf("site/count = %q/%d, want HQ/2", res.Site, res.ClientCount)
	}
	if res.Inventory.MDNS == nil || res.Inventory.MDNS.Status != "api-unavailable" || !strings.Contains(res.Human, "mdns: api-unavailable (UI-only; configuration unknown)") {
		t.Errorf("mDNS API unavailability missing from inventory: structured=%+v, human=%s", res.Inventory.MDNS, res.Human)
	}
	if res.Inventory.ControllerCategory != "advanced" {
		t.Errorf("controller_category = %q, want advanced", res.Inventory.ControllerCategory)
	}
	if len(res.Inventory.Devices) != 2 || res.Inventory.Devices[0].Name != "GW-CORE" {
		t.Errorf("devices = %+v, want gateway first (sorted)", res.Inventory.Devices)
	}
	if res.Inventory.Devices[0].Type != "gateway" || !res.Inventory.Devices[0].Upgrade {
		t.Errorf("gateway device = %+v, want type gateway + upgrade flag", res.Inventory.Devices[0])
	}
	if len(res.Inventory.Devices[0].Networks) != 2 {
		t.Errorf("gateway networks = %v, want both LANs bound via deviceMac", res.Inventory.Devices[0].Networks)
	}
	if res.Inventory.NetworkGateways["trusted"] != "GW-CORE" || res.Inventory.NetworkGateways["iot"] != "GW-CORE" {
		t.Errorf("NetworkGateways = %v", res.Inventory.NetworkGateways)
	}
	if len(res.Inventory.ACLScopes) != 2 {
		t.Fatalf("ACLScopes = %+v, want 2", res.Inventory.ACLScopes)
	}
	gw, sw := res.Inventory.ACLScopes[0], res.Inventory.ACLScopes[1]
	if gw.Scope != "gateway" || gw.RuleCount != 1 {
		t.Errorf("gateway scope = %+v, want 1 rule", gw)
	}
	if sw.Scope != "switch" || sw.RuleCount != 0 {
		t.Errorf("switch scope = %+v, want 0 rules", sw)
	}
	for _, want := range []string{"Site: HQ", "== Devices (2) ==", "== Networks (2) ==", "2 active clients", "gateway: 1 rule", "switch:  0 rules"} {
		if !strings.Contains(res.Human, want) {
			t.Errorf("human output missing %q:\n%s", want, res.Human)
		}
	}
	if len(res.Warnings) != 0 {
		t.Errorf("warnings = %v, want none", res.Warnings)
	}

	t.Run("debug flag is threaded to the client", func(t *testing.T) {
		// Every authenticated read of the inventory goes through the
		// client; without the --debug threading (pre-#75) the surface was
		// a silent no-op.
		out := captureStderr(t, func() {
			if _, err := p.Inventory(context.Background(), providers.ImportOptions{
				Host: ts.URL, ClientID: "admin", ClientSecret: "pw", Site: "hq", SkipTLSVerify: true, Debug: true,
			}); err != nil {
				t.Fatalf("Inventory: %v", err)
			}
		})
		for _, want := range []string{
			"[omada debug] POST https://",
			"/openapi/authorize/token?grant_type=client_credentials",
			"[omada debug] GET https://",
			"/openapi/v1/abc123/sites?",
			"/openapi/v1/abc123/sites/s1/lan-networks?",
			"/openapi/v1/abc123/sites/s1/networks/devices?",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("stderr missing %q (Debug not threaded): %s", want, out)
			}
		}
	})

	t.Run("no debug output without the flag", func(t *testing.T) {
		out := captureStderr(t, func() {
			if _, err := p.Inventory(context.Background(), providers.ImportOptions{
				Host: ts.URL, ClientID: "admin", ClientSecret: "pw", Site: "hq", SkipTLSVerify: true,
			}); err != nil {
				t.Fatalf("Inventory: %v", err)
			}
		})
		if strings.Contains(out, "[omada debug]") {
			t.Errorf("debug output without the flag: %s", out)
		}
	})

	// 6.2.x serves lan-networks rows without deviceMac: the gateway device
	// column must fall back to the network's gateway IP.
	t.Run("gateway binding via IP when deviceMac is absent", func(t *testing.T) {
		ts62 := omadaServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/openapi/authorize/token":
				writeEnvelope(w, 0, "", `{"accessToken":"t1"}`)
			case "/openapi/v1/abc123/sites":
				writeEnvelope(w, 0, "", `{"totalRows":1,"data":[{"id":"s1","name":"HQ"}]}`)
			case "/openapi/v1/abc123/sites/s1/lan-networks":
				writeEnvelope(w, 0, "", `{"totalRows":2,"data":[
					{"id":"n1","name":"Trusted","vlan":10,"purpose":"interface","gatewaySubnet":"10.0.0.1/24","dhcpSettingsVO":{"enable":true}},
					{"id":"n2","name":"IoT","vlan":20,"purpose":"interface","gatewaySubnet":"10.0.1.1/24","dhcpSettingsVO":{"enable":false}}
				]}`)
			case "/openapi/v1/abc123/sites/s1/networks/devices":
				writeEnvelope(w, 0, "", `{"totalRows":2,"data":[
					{"id":"d1","name":"GW-CORE","model":"GW-CORE","type":"gateway","mac":"aa:bb:cc:dd:ee:00","ip":"10.0.0.1","firmwareVersion":"2.2.3"},
					{"id":"d2","name":"SW-2428P","model":"SW-2428P","type":"switch","mac":"aa:bb:cc:dd:ee:01","ip":"10.0.0.253"}
				]}`)
			case "/openapi/v1/abc123/sites/s1/networks/client":
				writeEnvelope(w, 0, "", `{"totalRows":0,"data":[]}`)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		res, err := p.Inventory(context.Background(), providers.ImportOptions{
			Host: ts62.URL, ClientID: "admin", ClientSecret: "pw", Site: "hq", SkipTLSVerify: true,
		})
		if err != nil {
			t.Fatalf("Inventory: %v", err)
		}
		if res.Inventory.NetworkGateways["trusted"] != "GW-CORE" || res.Inventory.NetworkGateways["iot"] != "GW-CORE" {
			t.Errorf("NetworkGateways = %v, want both → GW-CORE via gateway IP", res.Inventory.NetworkGateways)
		}
		if len(res.Inventory.Devices[0].Networks) != 2 {
			t.Errorf("gateway networks = %v, want both LANs via gateway IP", res.Inventory.Devices[0].Networks)
		}
		if !strings.Contains(res.Human, "gateway: GW-CORE") {
			t.Errorf("human output must resolve the gateway device:\n%s", res.Human)
		}
	})

	t.Run("token mint failure propagates", func(t *testing.T) {
		bad := omadaServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/openapi/authorize/token" {
				writeEnvelope(w, -44106, "bad creds", "null")
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}))
		_, err := p.Inventory(context.Background(), providers.ImportOptions{Host: bad.URL, ClientID: "admin", ClientSecret: "bad", SkipTLSVerify: true})
		if err == nil || !strings.Contains(err.Error(), "token mint failed") {
			t.Errorf("error = %v, want token mint failed", err)
		}
	})

	t.Run("site selection error propagates", func(t *testing.T) {
		_, err := p.Inventory(context.Background(), providers.ImportOptions{Host: ts.URL, ClientID: "admin", ClientSecret: "pw", Site: "nope", SkipTLSVerify: true})
		if err == nil || !strings.Contains(err.Error(), "not found") {
			t.Errorf("error = %v, want site not found", err)
		}
	})
}

func TestNetworkList_Positional(t *testing.T) {
	nets := []omadabackend.Network{
		{Name: "lan", GatewaySubnet: "10.0.0.1/24"},
		{Name: "bare"},
		{Name: "iot", GatewaySubnet: "10.0.1.1/24"},
	}
	if got := networkList(nets, func(n omadabackend.Network) string { return n.CIDR() }); len(got) != 3 || got[0] != "10.0.0.0/24" || got[1] != "" || got[2] != "10.0.1.0/24" {
		t.Errorf("cidrs = %v, want positional with empty slot", got)
	}
	if got := networkList(nets, func(n omadabackend.Network) string { return n.Gateway() }); len(got) != 3 || got[1] != "" || got[2] != "10.0.1.1" {
		t.Errorf("gateways = %v, want positional with empty slot", got)
	}
}

// applyACLServer serves networks n1/n2/n3 plus mutable, per-scope ACL rule
// lists for ApplyACL tests. Reads and writes both use the per-scope Open
// API paths (BDD §4); creates return no payload, so the post-create
// refetch serves the updated scope list. The switch and gateway lists start
// with the given JSON rules and update as writes arrive; any write on an
// unexpected path or a write when writesAllowed is false fails the test.
func applyACLServer(t *testing.T, initialSwitch, initialGateway string, writesAllowed bool) *httptest.Server {
	t.Helper()
	switchState := initialSwitch
	gatewayState := initialGateway
	switchAfterCreate := `{"totalRows":1,"data":[{"id":"a9","description":"block-iot","status":true,"policy":0,"protocols":[256],"sourceType":"network","sourceIds":["n2"],"destinationType":"network","destinationIds":["n1"],"index":4}]}`
	switchAfterUpdate := `{"totalRows":1,"data":[{"id":"a1","description":"block-iot","status":true,"policy":0,"protocols":[256],"sourceType":"network","sourceIds":["n2"],"destinationType":"network","destinationIds":["n1"],"index":4}]}`
	gatewayAfterCreate := `{"totalRows":1,"data":[{"id":"a7","description":"block-iot","status":true,"policy":0,"protocols":[256],"sourceType":"network","sourceIds":["n2"],"destinationType":"network","destinationIds":["n1","n3"],"index":4}]}`
	ts := omadaServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/openapi/authorize/token":
			writeEnvelope(w, 0, "", `{"accessToken":"t1"}`)
		case r.URL.Path == "/openapi/v1/abc123/sites":
			writeEnvelope(w, 0, "", `{"totalRows":1,"data":[{"id":"s1","name":"HQ"}]}`)
		case r.URL.Path == "/openapi/v1/abc123/sites/s1/lan-networks":
			writeEnvelope(w, 0, "", threeNetworksJSON)
		case r.URL.Path == "/openapi/v1/abc123/sites/s1/acls/osw-acls" && r.Method == http.MethodPost:
			if !writesAllowed {
				t.Error("unexpected POST create when writes are not allowed")
			}
			writeEnvelope(w, 0, "", "null")
			switchState = switchAfterCreate
		case strings.HasPrefix(r.URL.Path, "/openapi/v1/abc123/sites/s1/acls/osw-acls/") && r.Method == http.MethodPut:
			if !writesAllowed {
				t.Error("unexpected PUT update when writes are not allowed")
			}
			writeEnvelope(w, 0, "", "null")
			switchState = switchAfterUpdate
		case r.URL.Path == "/openapi/v1/abc123/sites/s1/acls/osw-acls":
			writeEnvelope(w, 0, "", switchState)
		case r.URL.Path == "/openapi/v1/abc123/sites/s1/acls/osg-acls" && r.Method == http.MethodPost:
			if !writesAllowed {
				t.Error("unexpected POST create when writes are not allowed")
			}
			writeEnvelope(w, 0, "", "null")
			gatewayState = gatewayAfterCreate
		case r.URL.Path == "/openapi/v1/abc123/sites/s1/acls/osg-acls":
			writeEnvelope(w, 0, "", gatewayState)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	return ts
}

func applyOpts(ts *httptest.Server) providers.ImportOptions {
	return providers.ImportOptions{Host: ts.URL, ClientID: "admin", ClientSecret: "pw", Site: "HQ", SkipTLSVerify: true}
}

func aclApplyReq(policyName, action string, from, to []string) providers.ACLApplyRequest {
	return providers.ACLApplyRequest{PolicyName: policyName, From: from, To: to, Action: action}
}

func TestProviderApplyACL(t *testing.T) {
	const emptyList = `{"totalRows":0,"data":[]}`
	t.Run("creates a rule with resolved network ids", func(t *testing.T) {
		ts := applyACLServer(t, emptyList, emptyList, true)
		p := &OmadaProvider{}
		res, err := p.ApplyACL(context.Background(), aclApplyReq("block-iot", "deny", []string{"IoT"}, []string{"Trusted"}), applyOpts(ts))
		if err != nil {
			t.Fatalf("ApplyACL: %v", err)
		}
		if res.DryRun || res.Outcome != "created" || res.RuleID != "a9" {
			t.Errorf("result = %+v, want real created rule a9", res)
		}
		if res.Scope != "switch" || res.RuleName != "block-iot" {
			t.Errorf("scope/rule_name = %q %q, want switch block-iot", res.Scope, res.RuleName)
		}
		if len(res.FromCIDRs) != 1 || res.FromCIDRs[0] != "10.0.20.0/24" || len(res.ToCIDRs) != 1 || res.ToCIDRs[0] != "10.0.10.0/24" {
			t.Errorf("cidrs = from %v to %v, want resolved network CIDRs", res.FromCIDRs, res.ToCIDRs)
		}
		if len(res.FromGateways) != 1 || res.FromGateways[0] != "10.0.20.1" || len(res.ToGateways) != 1 || res.ToGateways[0] != "10.0.10.1" {
			t.Errorf("gateways = from %v to %v, want resolved network gateways", res.FromGateways, res.ToGateways)
		}
		if res.Before == res.After {
			t.Error("before/after evidence must differ after a real create")
		}
		var before, after []omadabackend.ACLRule
		if err := json.Unmarshal([]byte(res.Before), &before); err != nil {
			t.Fatalf("before evidence %q: %v", res.Before, err)
		}
		if err := json.Unmarshal([]byte(res.After), &after); err != nil {
			t.Fatalf("after evidence %q: %v", res.After, err)
		}
		if len(before) != 0 || len(after) != 1 || after[0].ID != "a9" || after[0].Policy != omadabackend.ACLPolicyDeny {
			t.Errorf("evidence = before %d rules, after %+v; want empty before, a9 after", len(before), after)
		}
	})

	t.Run("creates a gateway scope rule with direction", func(t *testing.T) {
		var gotBody string
		var wrote bool
		ts := omadaServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/openapi/authorize/token":
				writeEnvelope(w, 0, "", `{"accessToken":"t1"}`)
			case r.URL.Path == "/openapi/v1/abc123/sites":
				writeEnvelope(w, 0, "", `{"totalRows":1,"data":[{"id":"s1","name":"HQ"}]}`)
			case r.URL.Path == "/openapi/v1/abc123/sites/s1/lan-networks":
				writeEnvelope(w, 0, "", threeNetworksJSON)
			case r.URL.Path == "/openapi/v1/abc123/sites/s1/acls/osg-acls" && r.Method == http.MethodPost:
				wrote = true
				gotBody = readReqBody(t, r)
				writeEnvelope(w, 0, "", "null")
			case r.URL.Path == "/openapi/v1/abc123/sites/s1/acls/osw-acls":
				writeEnvelope(w, 0, "", emptyList)
			case r.URL.Path == "/openapi/v1/abc123/sites/s1/acls/osg-acls":
				if wrote {
					writeEnvelope(w, 0, "", `{"totalRows":1,"data":[{"id":"a7","status":true,"policy":0,"protocols":[256],"sourceType":"network","sourceIds":["n2"],"destinationType":"network","destinationIds":["n1","n3"]}]}`)
					return
				}
				writeEnvelope(w, 0, "", emptyList)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		p := &OmadaProvider{}
		res, err := p.ApplyACL(context.Background(), providers.ACLApplyRequest{
			From: []string{"IoT"}, To: []string{"Trusted", "Guest"}, Action: "deny", Scope: "gateway",
		}, applyOpts(ts))
		if err != nil {
			t.Fatalf("ApplyACL: %v", err)
		}
		if res.Scope != "gateway" || res.RuleID != "a7" {
			t.Errorf("scope = %q rule_id = %q, want gateway a7", res.Scope, res.RuleID)
		}
		var body struct {
			SourceIDs   []string                  `json:"sourceIds"`
			DestIDs     []string                  `json:"destinationIds"`
			Protocols   []int                     `json:"protocols"`
			Direction   omadabackend.ACLDirection `json:"direction"`
			BindingType *int                      `json:"bindingType"`
			Syslog      bool                      `json:"syslog"`
			StateMode   int                       `json:"stateMode"`
			States      map[string]bool           `json:"states"`
		}
		if err := json.Unmarshal([]byte(gotBody), &body); err != nil {
			t.Fatalf("request body %q: %v", gotBody, err)
		}
		if body.BindingType != nil {
			t.Errorf("gateway wire body bindingType = %v, want omitted", *body.BindingType)
		}
		if !body.Syslog || body.StateMode != 0 || len(body.States) != 4 {
			t.Errorf("wire state tracking = syslog %v stateMode %d states %v, want syslog/stateMode/4 states", body.Syslog, body.StateMode, body.States)
		}
		if !body.Direction.LANToLAN || body.Direction.LANToWAN {
			t.Errorf("wire direction = %+v, want lanToLan only", body.Direction)
		}
		if len(body.SourceIDs) != 1 || body.SourceIDs[0] != "n2" || len(body.DestIDs) != 2 {
			t.Errorf("wire endpoints = %v -> %v, want n2 -> n1,n3", body.SourceIDs, body.DestIDs)
		}
		if !omadabackend.ProtocolsEqual(body.Protocols, []int{omadabackend.ProtocolAll}) {
			t.Errorf("wire protocols = %v, want [256]", body.Protocols)
		}
	})

	t.Run("idempotent when rule already active", func(t *testing.T) {
		ts := applyACLServer(t, `{"totalRows":1,"data":[{"id":"a1","description":"block-iot","status":true,"policy":0,"sourceType":"network","sourceIds":["n2"],"destinationType":"network","destinationIds":["n1"],"index":4}]}`, emptyList, false)
		p := &OmadaProvider{}
		res, err := p.ApplyACL(context.Background(), aclApplyReq("", "deny", []string{"IoT"}, []string{"Trusted"}), applyOpts(ts))
		if err != nil {
			t.Fatalf("ApplyACL: %v", err)
		}
		if res.Outcome != "unchanged" || res.RuleID != "a1" {
			t.Errorf("result = %+v, want unchanged rule a1", res)
		}
		if res.Before != res.After {
			t.Error("before/after evidence must be identical when nothing changed")
		}
	})

	t.Run("multi-dest cover of a singleton request is unchanged", func(t *testing.T) {
		// A same-action status-on rule covering more destinations than the
		// request satisfies the request: no write, outcome unchanged.
		ts := applyACLServer(t, `{"totalRows":1,"data":[{"id":"a1","description":"block-iot","status":true,"policy":0,"protocols":[256],"sourceType":"network","sourceIds":["n2"],"destinationType":"network","destinationIds":["n1","n3"],"index":4}]}`, emptyList, false)
		p := &OmadaProvider{}
		res, err := p.ApplyACL(context.Background(), aclApplyReq("", "deny", []string{"IoT"}, []string{"Trusted"}), applyOpts(ts))
		if err != nil {
			t.Fatalf("ApplyACL: %v", err)
		}
		if res.Outcome != "unchanged" || res.RuleID != "a1" {
			t.Errorf("result = %+v, want unchanged covering rule a1", res)
		}
		if res.Before != res.After {
			t.Error("covered request must not mutate")
		}
	})

	t.Run("narrower protocol request against an all-protocols rule creates", func(t *testing.T) {
		// The existing rule is broader (all protocols), so it does not cover
		// the narrower request: a new rule is created instead of fighting it.
		var gotBody string
		var wrote bool
		ts := omadaServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/openapi/authorize/token":
				writeEnvelope(w, 0, "", `{"accessToken":"t1"}`)
			case r.URL.Path == "/openapi/v1/abc123/sites":
				writeEnvelope(w, 0, "", `{"totalRows":1,"data":[{"id":"s1","name":"HQ"}]}`)
			case r.URL.Path == "/openapi/v1/abc123/sites/s1/lan-networks":
				writeEnvelope(w, 0, "", threeNetworksJSON)
			case r.URL.Path == "/openapi/v1/abc123/sites/s1/acls/osg-acls":
				writeEnvelope(w, 0, "", emptyList)
			case r.URL.Path == "/openapi/v1/abc123/sites/s1/acls/osw-acls" && r.Method == http.MethodPost:
				wrote = true
				gotBody = readReqBody(t, r)
				writeEnvelope(w, 0, "", "null")
			case r.URL.Path == "/openapi/v1/abc123/sites/s1/acls/osw-acls":
				if wrote {
					writeEnvelope(w, 0, "", `{"totalRows":1,"data":[{"id":"a9","status":true,"policy":0,"protocols":[6],"sourceType":"network","sourceIds":["n2"],"destinationType":"network","destinationIds":["n1"]}]}`)
					return
				}
				writeEnvelope(w, 0, "", `{"totalRows":1,"data":[{"id":"a1","description":"block-iot","status":true,"policy":0,"protocols":[256],"sourceType":"network","sourceIds":["n2"],"destinationType":"network","destinationIds":["n1"],"index":4}]}`)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		p := &OmadaProvider{}
		res, err := p.ApplyACL(context.Background(), providers.ACLApplyRequest{
			From: []string{"IoT"}, To: []string{"Trusted"}, Action: "deny", Protocols: []int{6},
		}, applyOpts(ts))
		if err != nil {
			t.Fatalf("ApplyACL: %v", err)
		}
		if res.Outcome != "created" || res.RuleID != "a9" {
			t.Errorf("result = %+v, want created a9 (broader rule never covers)", res)
		}
		var body struct {
			Protocols []int `json:"protocols"`
		}
		if err := json.Unmarshal([]byte(gotBody), &body); err != nil {
			t.Fatalf("request body %q: %v", gotBody, err)
		}
		if !omadabackend.ProtocolsEqual(body.Protocols, []int{6}) {
			t.Errorf("wire protocols = %v, want [6]", body.Protocols)
		}
	})

	t.Run("empty protocols equals an all-protocols rule", func(t *testing.T) {
		ts := applyACLServer(t, `{"totalRows":1,"data":[{"id":"a1","description":"block-iot","status":true,"policy":0,"protocols":[256],"sourceType":"network","sourceIds":["n2"],"destinationType":"network","destinationIds":["n1"],"index":4}]}`, emptyList, false)
		p := &OmadaProvider{}
		res, err := p.ApplyACL(context.Background(), aclApplyReq("", "deny", []string{"IoT"}, []string{"Trusted"}), applyOpts(ts))
		if err != nil {
			t.Fatalf("ApplyACL: %v", err)
		}
		if res.Outcome != "unchanged" {
			t.Errorf("result = %+v, want unchanged (empty ≡ [256])", res)
		}
	})

	t.Run("enables a matching disabled rule", func(t *testing.T) {
		ts := applyACLServer(t, `{"totalRows":1,"data":[{"id":"a1","description":"block-iot","status":false,"policy":0,"sourceType":"network","sourceIds":["n2"],"destinationType":"network","destinationIds":["n1"],"index":4}]}`, emptyList, true)
		p := &OmadaProvider{}
		res, err := p.ApplyACL(context.Background(), aclApplyReq("", "deny", []string{"IoT"}, []string{"Trusted"}), applyOpts(ts))
		if err != nil {
			t.Fatalf("ApplyACL: %v", err)
		}
		if res.Outcome != "enabled" || res.RuleID != "a1" {
			t.Errorf("result = %+v, want enabled rule a1", res)
		}
	})

	t.Run("rejects conflicting action", func(t *testing.T) {
		ts := applyACLServer(t, `{"totalRows":1,"data":[{"id":"a1","description":"allow-iot","status":true,"policy":1,"sourceType":"network","sourceIds":["n2"],"destinationType":"network","destinationIds":["n1"],"index":4}]}`, emptyList, false)
		p := &OmadaProvider{}
		_, err := p.ApplyACL(context.Background(), aclApplyReq("", "deny", []string{"IoT"}, []string{"Trusted"}), applyOpts(ts))
		if err == nil || !strings.Contains(err.Error(), "conflicting") {
			t.Fatalf("ApplyACL error = %v, want conflicting rule error", err)
		}
	})

	t.Run("scopes never cover each other", func(t *testing.T) {
		// A covering switch rule must not satisfy a gateway-scope request.
		var wrote bool
		ts := omadaServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/openapi/authorize/token":
				writeEnvelope(w, 0, "", `{"accessToken":"t1"}`)
			case r.URL.Path == "/openapi/v1/abc123/sites":
				writeEnvelope(w, 0, "", `{"totalRows":1,"data":[{"id":"s1","name":"HQ"}]}`)
			case r.URL.Path == "/openapi/v1/abc123/sites/s1/lan-networks":
				writeEnvelope(w, 0, "", threeNetworksJSON)
			case r.URL.Path == "/openapi/v1/abc123/sites/s1/acls/osg-acls" && r.Method == http.MethodPost:
				wrote = true
				writeEnvelope(w, 0, "", "null")
			case r.URL.Path == "/openapi/v1/abc123/sites/s1/acls/osg-acls":
				if wrote {
					writeEnvelope(w, 0, "", `{"totalRows":1,"data":[{"id":"a7","status":true,"policy":0,"protocols":[256],"sourceType":"network","sourceIds":["n2"],"destinationType":"network","destinationIds":["n1"]}]}`)
					return
				}
				writeEnvelope(w, 0, "", emptyList)
			case r.URL.Path == "/openapi/v1/abc123/sites/s1/acls/osw-acls":
				// A covering switch rule exists, but it must not satisfy a
				// gateway-scope request.
				writeEnvelope(w, 0, "", `{"totalRows":1,"data":[{"id":"a1","description":"block-iot","status":true,"policy":0,"sourceType":"network","sourceIds":["n2"],"destinationType":"network","destinationIds":["n1"],"index":4}]}`)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		p := &OmadaProvider{}
		res, err := p.ApplyACL(context.Background(), providers.ACLApplyRequest{
			From: []string{"IoT"}, To: []string{"Trusted"}, Action: "deny", Scope: "gateway",
		}, applyOpts(ts))
		if err != nil {
			t.Fatalf("ApplyACL: %v", err)
		}
		if res.Outcome != "created" || res.Scope != "gateway" || res.RuleID != "a7" {
			t.Errorf("result = %+v, want created a7 in the gateway scope", res)
		}
	})

	t.Run("dry run never mutates", func(t *testing.T) {
		ts := applyACLServer(t, emptyList, emptyList, false)
		p := &OmadaProvider{}
		res, err := p.ApplyACL(context.Background(), providers.ACLApplyRequest{
			From: []string{"IoT"}, To: []string{"Trusted"}, Action: "deny", DryRun: true,
		}, applyOpts(ts))
		if err != nil {
			t.Fatalf("ApplyACL: %v", err)
		}
		if !res.DryRun || res.Outcome != "created" {
			t.Errorf("result = %+v, want planned create with dry_run true", res)
		}
		if res.Before != res.After {
			t.Error("dry run must not change before/after evidence")
		}
	})

	t.Run("unknown network name lists available names", func(t *testing.T) {
		ts := applyACLServer(t, emptyList, emptyList, false)
		p := &OmadaProvider{}
		_, err := p.ApplyACL(context.Background(), aclApplyReq("", "deny", []string{"Missing"}, []string{"Trusted"}), applyOpts(ts))
		if err == nil || !strings.Contains(err.Error(), "Trusted") || !strings.Contains(err.Error(), "IoT") {
			t.Fatalf("ApplyACL error = %v, want available network names listed", err)
		}
	})

	t.Run("invalid request is rejected before any controller request", func(t *testing.T) {
		p := &OmadaProvider{}
		opts := providers.ImportOptions{Host: "https://127.0.0.1:1"}
		cases := []struct {
			name string
			req  providers.ACLApplyRequest
			want string
		}{
			{"empty from", providers.ACLApplyRequest{From: nil, To: []string{"b"}, Action: "deny"}, "from is required"},
			{"empty to", providers.ACLApplyRequest{From: []string{"a"}, To: nil, Action: "deny"}, "to is required"},
			{"bad action", providers.ACLApplyRequest{From: []string{"a"}, To: []string{"b"}, Action: "drop"}, "action"},
			{"eap scope refused", providers.ACLApplyRequest{From: []string{"a"}, To: []string{"b"}, Action: "deny", Scope: "eap"}, "not supported"},
			{"bogus scope refused", providers.ACLApplyRequest{From: []string{"a"}, To: []string{"b"}, Action: "deny", Scope: "bogus"}, "not supported"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := p.ApplyACL(context.Background(), tc.req, opts)
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("ApplyACL error = %v, want %q", err, tc.want)
				}
			})
		}
	})

	t.Run("session failures propagate", func(t *testing.T) {
		p := &OmadaProvider{}
		_, err := p.ApplyACL(context.Background(), providers.ACLApplyRequest{
			From: []string{"a"}, To: []string{"b"}, Action: "deny",
		}, providers.ImportOptions{Host: "https://127.0.0.1:1", ClientID: "u", ClientSecret: "p"})
		if err == nil {
			t.Fatal("expected session failure to propagate")
		}
	})

	t.Run("sites fetch failure propagates", func(t *testing.T) {
		ts := omadaServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/openapi/authorize/token":
				writeEnvelope(w, 0, "", `{"accessToken":"t1"}`)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		p := &OmadaProvider{}
		_, err := p.ApplyACL(context.Background(), aclApplyReq("", "deny", []string{"IoT"}, []string{"Trusted"}), applyOpts(ts))
		if err == nil || !strings.Contains(err.Error(), "fetching sites") {
			t.Fatalf("ApplyACL error = %v, want sites fetch failure", err)
		}
	})

	t.Run("networks fetch failure propagates", func(t *testing.T) {
		ts := omadaServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/openapi/authorize/token":
				writeEnvelope(w, 0, "", `{"accessToken":"t1"}`)
			case "/openapi/v1/abc123/sites":
				writeEnvelope(w, 0, "", `{"totalRows":1,"data":[{"id":"s1","name":"HQ"}]}`)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		p := &OmadaProvider{}
		_, err := p.ApplyACL(context.Background(), aclApplyReq("", "deny", []string{"IoT"}, []string{"Trusted"}), applyOpts(ts))
		if err == nil || !strings.Contains(err.Error(), "fetching networks") {
			t.Fatalf("ApplyACL error = %v, want networks fetch failure", err)
		}
	})

	t.Run("acl fetch failure propagates", func(t *testing.T) {
		ts := omadaServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/openapi/authorize/token":
				writeEnvelope(w, 0, "", `{"accessToken":"t1"}`)
			case "/openapi/v1/abc123/sites":
				writeEnvelope(w, 0, "", `{"totalRows":1,"data":[{"id":"s1","name":"HQ"}]}`)
			case "/openapi/v1/abc123/sites/s1/lan-networks":
				writeEnvelope(w, 0, "", `{"totalRows":3,"data":[
					{"id":"n1","name":"Trusted","gatewaySubnet":"10.0.10.1/24"},
					{"id":"n2","name":"IoT","gatewaySubnet":"10.0.20.1/24"},
					{"id":"n3","name":"Guest","gatewaySubnet":"10.0.30.1/24"}]}`)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		p := &OmadaProvider{}
		_, err := p.ApplyACL(context.Background(), aclApplyReq("", "deny", []string{"IoT"}, []string{"Trusted"}), applyOpts(ts))
		if err == nil || !strings.Contains(err.Error(), "fetching ACL rules") {
			t.Fatalf("ApplyACL error = %v, want ACL fetch failure", err)
		}
	})

	t.Run("create failure propagates", func(t *testing.T) {
		ts := omadaServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/openapi/authorize/token":
				writeEnvelope(w, 0, "", `{"accessToken":"t1"}`)
			case r.URL.Path == "/openapi/v1/abc123/sites":
				writeEnvelope(w, 0, "", `{"totalRows":1,"data":[{"id":"s1","name":"HQ"}]}`)
			case r.URL.Path == "/openapi/v1/abc123/sites/s1/lan-networks":
				writeEnvelope(w, 0, "", threeNetworksJSON)
			case r.URL.Path == "/openapi/v1/abc123/sites/s1/acls/osw-acls" && r.Method == http.MethodPost:
				writeEnvelope(w, -1005, "no permission", "null")
			case r.URL.Path == "/openapi/v1/abc123/sites/s1/acls/osw-acls":
				writeEnvelope(w, 0, "", emptyList)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		p := &OmadaProvider{}
		_, err := p.ApplyACL(context.Background(), aclApplyReq("", "deny", []string{"IoT"}, []string{"Trusted"}), applyOpts(ts))
		if err == nil || !strings.Contains(err.Error(), "creating ACL rule") {
			t.Fatalf("ApplyACL error = %v, want create failure", err)
		}
	})

	t.Run("enable failure propagates", func(t *testing.T) {
		ts := omadaServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/openapi/authorize/token":
				writeEnvelope(w, 0, "", `{"accessToken":"t1"}`)
			case r.URL.Path == "/openapi/v1/abc123/sites":
				writeEnvelope(w, 0, "", `{"totalRows":1,"data":[{"id":"s1","name":"HQ"}]}`)
			case r.URL.Path == "/openapi/v1/abc123/sites/s1/lan-networks":
				writeEnvelope(w, 0, "", threeNetworksJSON)
			case strings.HasPrefix(r.URL.Path, "/openapi/v1/abc123/sites/s1/acls/osw-acls/") && r.Method == http.MethodPut:
				writeEnvelope(w, -1005, "no permission", "null")
			case r.URL.Path == "/openapi/v1/abc123/sites/s1/acls/osw-acls":
				writeEnvelope(w, 0, "", `{"totalRows":1,"data":[{"id":"a1","description":"block-iot","status":false,"policy":0,"sourceType":"network","sourceIds":["n2"],"destinationType":"network","destinationIds":["n1"],"index":4}]}`)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		p := &OmadaProvider{}
		_, err := p.ApplyACL(context.Background(), aclApplyReq("", "deny", []string{"IoT"}, []string{"Trusted"}), applyOpts(ts))
		if err == nil || !strings.Contains(err.Error(), "updating ACL rule") {
			t.Fatalf("ApplyACL error = %v, want enable failure", err)
		}
	})

	t.Run("refetch failure after create propagates", func(t *testing.T) {
		var wrote bool
		ts := omadaServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/openapi/authorize/token":
				writeEnvelope(w, 0, "", `{"accessToken":"t1"}`)
			case r.URL.Path == "/openapi/v1/abc123/sites":
				writeEnvelope(w, 0, "", `{"totalRows":1,"data":[{"id":"s1","name":"HQ"}]}`)
			case r.URL.Path == "/openapi/v1/abc123/sites/s1/lan-networks":
				writeEnvelope(w, 0, "", threeNetworksJSON)
			case r.URL.Path == "/openapi/v1/abc123/sites/s1/acls/osw-acls" && r.Method == http.MethodPost:
				wrote = true
				writeEnvelope(w, 0, "", "null")
			case r.URL.Path == "/openapi/v1/abc123/sites/s1/acls/osw-acls":
				if wrote {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				writeEnvelope(w, 0, "", emptyList)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		p := &OmadaProvider{}
		_, err := p.ApplyACL(context.Background(), aclApplyReq("", "deny", []string{"IoT"}, []string{"Trusted"}), applyOpts(ts))
		if err == nil || !strings.Contains(err.Error(), "refetching ACL rules") {
			t.Fatalf("ApplyACL error = %v, want refetch failure", err)
		}
	})

	t.Run("allow action creates an accept rule", func(t *testing.T) {
		var gotBody string
		var wrote bool
		ts := omadaServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/openapi/authorize/token":
				writeEnvelope(w, 0, "", `{"accessToken":"t1"}`)
			case r.URL.Path == "/openapi/v1/abc123/sites":
				writeEnvelope(w, 0, "", `{"totalRows":1,"data":[{"id":"s1","name":"HQ"}]}`)
			case r.URL.Path == "/openapi/v1/abc123/sites/s1/lan-networks":
				writeEnvelope(w, 0, "", threeNetworksJSON)
			case r.URL.Path == "/openapi/v1/abc123/sites/s1/acls/osg-acls":
				writeEnvelope(w, 0, "", emptyList)
			case r.URL.Path == "/openapi/v1/abc123/sites/s1/acls/osw-acls" && r.Method == http.MethodPost:
				wrote = true
				gotBody = readReqBody(t, r)
				writeEnvelope(w, 0, "", "null")
			case r.URL.Path == "/openapi/v1/abc123/sites/s1/acls/osw-acls":
				if wrote {
					writeEnvelope(w, 0, "", `{"totalRows":1,"data":[{"id":"a8","status":true,"policy":1,"sourceType":"network","sourceIds":["n1"],"destinationType":"network","destinationIds":["n2"]}]}`)
					return
				}
				writeEnvelope(w, 0, "", emptyList)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		p := &OmadaProvider{}
		res, err := p.ApplyACL(context.Background(), aclApplyReq("", "allow", []string{"Trusted"}, []string{"IoT"}), applyOpts(ts))
		if err != nil {
			t.Fatalf("ApplyACL: %v", err)
		}
		if res.Outcome != "created" || res.RuleID != "a8" {
			t.Errorf("result = %+v, want created accept rule a8", res)
		}
		var body struct {
			Policy omadabackend.ACLPolicy `json:"policy"`
		}
		if err := json.Unmarshal([]byte(gotBody), &body); err != nil {
			t.Fatalf("request body %q: %v", gotBody, err)
		}
		if body.Policy != omadabackend.ACLPolicyPermit {
			t.Errorf("policy = %v, want permit (1) for allow action", body.Policy)
		}
	})

	t.Run("policy name default derives from endpoint sets", func(t *testing.T) {
		var gotBody string
		var wrote bool
		ts := omadaServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/openapi/authorize/token":
				writeEnvelope(w, 0, "", `{"accessToken":"t1"}`)
			case r.URL.Path == "/openapi/v1/abc123/sites":
				writeEnvelope(w, 0, "", `{"totalRows":1,"data":[{"id":"s1","name":"HQ"}]}`)
			case r.URL.Path == "/openapi/v1/abc123/sites/s1/lan-networks":
				writeEnvelope(w, 0, "", threeNetworksJSON)
			case r.URL.Path == "/openapi/v1/abc123/sites/s1/acls/osg-acls":
				writeEnvelope(w, 0, "", emptyList)
			case r.URL.Path == "/openapi/v1/abc123/sites/s1/acls/osw-acls" && r.Method == http.MethodPost:
				wrote = true
				gotBody = readReqBody(t, r)
				writeEnvelope(w, 0, "", "null")
			case r.URL.Path == "/openapi/v1/abc123/sites/s1/acls/osw-acls":
				if wrote {
					writeEnvelope(w, 0, "", `{"totalRows":1,"data":[{"id":"a9","status":true,"policy":0,"sourceType":"network","sourceIds":["n2"],"destinationType":"network","destinationIds":["n1","n3"]}]}`)
					return
				}
				writeEnvelope(w, 0, "", emptyList)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		p := &OmadaProvider{}
		res, err := p.ApplyACL(context.Background(), aclApplyReq("", "deny", []string{"IoT"}, []string{"Trusted", "Guest"}), applyOpts(ts))
		if err != nil {
			t.Fatalf("ApplyACL: %v", err)
		}
		var body struct {
			Description string `json:"description"`
		}
		if err := json.Unmarshal([]byte(gotBody), &body); err != nil {
			t.Fatalf("request body %q: %v", gotBody, err)
		}
		if body.Description != "iot-trusted-guest-deny" {
			t.Errorf("derived rule name = %q, want iot-trusted-guest-deny", body.Description)
		}
		if res.RuleID != "a9" {
			t.Errorf("rule_id = %q, want a9 from refetch", res.RuleID)
		}
	})
}

func TestProviderImplementsACLApplier(t *testing.T) {
	var _ providers.ACLApplier = (*OmadaProvider)(nil)
}

// TestLookupACLMatch_NamedRuleMustCoverRequestedEndpoints reproduces the
// Omada side of #186: a name-first match whose endpoints do not cover the
// requested from/to must not satisfy the check — the name is a candidate
// identity, and endpoint coverage decides the verdict.
func TestLookupACLMatch_NamedRuleMustCoverRequestedEndpoints(t *testing.T) {
	rules := []omadabackend.ACLRule{
		{ID: "a-wrong", Name: "Deny Personal to Gaming", Status: true,
			Policy: omadabackend.ACLPolicyDeny, SourceName: "personal", DestName: "gaming"},
		{ID: "a-right", Name: "Deny IoT to Servers", Status: true,
			Policy: omadabackend.ACLPolicyDeny, SourceName: "iot", DestName: "servers"},
	}
	// Requested policy named like the wrong-endpoint rule (policy names in
	// specs are the sanitized slug of the rule name): the name must not
	// produce an enforced verdict for different endpoints.
	req := providers.ACLCheckRequest{
		PolicyName: omadabackend.SanitizeName("Deny Personal to Gaming"), From: "iot", To: "servers", Action: "deny",
	}
	m := lookupACLMatch(rules, req)
	if m == nil || m.Rule.ID != "a-right" {
		t.Errorf("expected the endpoint-covering rule, got %+v", m)
	}
	if m != nil && m.Rule.ID == "a-wrong" {
		t.Fatal("wrong-endpoint rule matched by name")
	}
	if m != nil && m.MatchedBy != "endpoints" {
		t.Errorf("match attribution = %q, want endpoints", m.MatchedBy)
	}

	// A name-only request (no declared endpoints) keeps the name shortcut.
	nameOnly := providers.ACLCheckRequest{PolicyName: omadabackend.SanitizeName("Deny Personal to Gaming"), Action: "deny"}
	m2 := lookupACLMatch(rules, nameOnly)
	if m2 == nil || m2.Rule.ID != "a-wrong" || m2.MatchedBy != "name" {
		t.Errorf("name-only request should match by name, got %+v", m2)
	}
}

// TestPlanNatHoldsClearly verifies the published catalog and device verification boundary.
func TestPlanNatPortForwardingPreview(t *testing.T) {
	var writes []string
	ts := omadaServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/openapi/authorize/token"):
			writeEnvelope(w, 0, "", `{"accessToken":"t1"}`)
		case r.Method != http.MethodGet:
			// Every non-token write is recorded and refused: PlanNat must never touch a mutation path.
			writes = append(writes, r.Method+" "+r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		case strings.Contains(r.URL.Path, "/nat/port-forwardings"):
			writeEnvelope(w, 0, "", `{"totalRows":1,"data":[{"id":"pf-1","name":"web","status":true,"from":0,"externalPort":"443","forwardIp":"10.0.40.10","forwardPort":"443","protocol":1,"dmz":false}]}`)
		case strings.Contains(r.URL.Path, "/sites"):
			writeEnvelope(w, 0, "", `{"totalRows":1,"data":[{"siteId":"s1","name":"HQ"}]}`)
		case strings.Contains(r.URL.Path, "/devices"):
			writeEnvelope(w, 0, "", `{"totalRows":0,"data":[]}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	p := &OmadaProvider{}
	plan, err := p.PlanNat(context.Background(), providers.NatApplyRequest{
		Operation: "port_forward",
		Action:    "create",
		Spec: providers.NatRuleSpec{
			Port:      "443",
			Target:    "10.0.40.10",
			LocalPort: "443",
			Protocol:  "tcp",
		},
	}, providers.ImportOptions{Host: ts.URL, ClientID: "admin", ClientSecret: "pw", Site: "HQ", SkipTLSVerify: true})
	if err != nil {
		t.Fatalf("PlanNat: %v", err)
	}
	if plan.Provider != "omada" || plan.Outcome != "would_create" {
		t.Errorf("plan = %+v, want would_create", plan)
	}
	if len(plan.Comparison.Candidates) == 0 {
		t.Error("the plan should identify candidate rules")
	}
	if !strings.Contains(plan.Before, "pf-1") {
		t.Errorf("the plan should carry the current rules as Before evidence, got %q", plan.Before)
	}
	if len(writes) > 0 {
		t.Errorf("PlanNat must issue zero writes, saw %v", writes)
	}
}

// TestApplyNatPortForwardingCreate verifies that port-forwarding create
// works on the verified 6.3 hardware controller schema.
func TestApplyNatPortForwardingCreate(t *testing.T) {
	var writes []string
	var createdRule map[string]interface{}
	ts := omadaServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/openapi/authorize/token"):
			writeEnvelope(w, 0, "", `{"accessToken":"t1"}`)
		case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/nat/port-forwardings"):
			writes = append(writes, r.Method+" "+r.URL.Path)
			// Parse the created rule from the request body.
			var rule map[string]interface{}
			if err := json.NewDecoder(r.Body).Decode(&rule); err != nil {
				t.Errorf("decoding create request: %v", err)
			}
			createdRule = rule
			// Return the created rule with an ID (simulating the controller's behavior after create).
			writeEnvelope(w, 0, "", `{"id":"pf-2"}`)
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/nat/port-forwardings"):
			writeEnvelope(w, 0, "", `{"totalRows":1,"data":[{"id":"pf-1","name":"test-rule","status":true,"externalPort":"8443","forwardIp":"10.0.40.10","forwardPort":"443","protocol":1,"interfaceWanPortId":["0"]}]}`)
		case strings.Contains(r.URL.Path, "/internet/basic-info"):
			writeEnvelope(w, 0, "", `{"portList":[{"portId":"0","portMode":0,"name":"WAN1"},{"portId":"1","portMode":1,"name":"LAN1"}]}`)
		case strings.Contains(r.URL.Path, "/sites"):
			writeEnvelope(w, 0, "", `{"totalRows":1,"data":[{"siteId":"s1","name":"HQ"}]}`)
		case strings.Contains(r.URL.Path, "/devices"):
			writeEnvelope(w, 0, "", `{"totalRows":0,"data":[]}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	p := &OmadaProvider{}
	res, err := p.ApplyNat(context.Background(), providers.NatApplyRequest{
		Operation: "port_forward",
		Action:    "create",
		DryRun:    false,
		Spec: providers.NatRuleSpec{
			Port:      "9443",
			Target:    "10.0.40.20",
			LocalPort: "9443",
			Protocol:  "tcp",
			Label:     "new-test-rule",
		},
	}, providers.ImportOptions{Host: ts.URL, ClientID: "admin", ClientSecret: "pw", Site: "HQ", SkipTLSVerify: true})
	if err != nil {
		t.Fatalf("ApplyNat: %v", err)
	}
	if res.Outcome != "created" {
		t.Errorf("outcome = %q, want created", res.Outcome)
	}
	if res.RuleUUID != "pf-2" {
		t.Errorf("ruleUUID = %q, want pf-2", res.RuleUUID)
	}
	if len(writes) != 1 {
		t.Errorf("expected 1 write, got %d: %v", len(writes), writes)
	}
	if name, ok := createdRule["name"].(string); !ok || name != "new-test-rule" {
		t.Errorf("created rule name = %v, want new-test-rule", createdRule["name"])
	}
	if port, ok := createdRule["externalPort"].(string); !ok || port != "9443" {
		t.Errorf("created rule externalPort = %v, want 9443", createdRule["externalPort"])
	}
	if wanIDs, ok := createdRule["interfaceWanPortId"].([]interface{}); !ok || len(wanIDs) != 1 || wanIDs[0] != "0" {
		t.Errorf("created rule WAN bindings = %v, want [0]", createdRule["interfaceWanPortId"])
	}
}

// TestApplyNatPortForwardingUpdate verifies that port-forwarding update works.
func TestApplyNatPortForwardingUpdate(t *testing.T) {
	var updatedRule map[string]interface{}
	ts := omadaServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/openapi/authorize/token"):
			writeEnvelope(w, 0, "", `{"accessToken":"t1"}`)
		case r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/nat/port-forwardings/pf-1"):
			var rule map[string]interface{}
			if err := json.NewDecoder(r.Body).Decode(&rule); err != nil {
				t.Errorf("decoding update request: %v", err)
			}
			updatedRule = rule
			writeEnvelope(w, 0, "", `{}`)
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/nat/port-forwardings"):
			writeEnvelope(w, 0, "", `{"totalRows":1,"data":[{"id":"pf-1","name":"test-rule","status":true,"externalPort":"8443","forwardIp":"10.0.40.10","forwardPort":"443","protocol":1,"interfaceWanPortId":["0"]}]}`)
		case strings.Contains(r.URL.Path, "/sites"):
			writeEnvelope(w, 0, "", `{"totalRows":1,"data":[{"siteId":"s1","name":"HQ"}]}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	p := &OmadaProvider{}
	res, err := p.ApplyNat(context.Background(), providers.NatApplyRequest{
		Operation: "port_forward",
		Action:    "update",
		RuleUUID:  "pf-1",
		DryRun:    false,
		Spec: providers.NatRuleSpec{
			Port:     "9443",
			Target:   "10.0.40.20",
			Protocol: "udp",
		},
	}, providers.ImportOptions{Host: ts.URL, ClientID: "admin", ClientSecret: "pw", Site: "HQ", SkipTLSVerify: true})
	if err != nil {
		t.Fatalf("ApplyNat: %v", err)
	}
	if res.Outcome != "updated" {
		t.Errorf("outcome = %q, want updated", res.Outcome)
	}
	if res.RuleUUID != "pf-1" {
		t.Errorf("ruleUUID = %q, want pf-1", res.RuleUUID)
	}
	if port, ok := updatedRule["externalPort"].(string); !ok || port != "9443" {
		t.Errorf("updated rule externalPort = %v, want 9443", updatedRule["externalPort"])
	}
	if ip, ok := updatedRule["forwardIp"].(string); !ok || ip != "10.0.40.20" {
		t.Errorf("updated rule forwardIp = %v, want 10.0.40.20", updatedRule["forwardIp"])
	}
}

// TestApplyNatPortForwardingDelete verifies that port-forwarding delete works.
func TestApplyNatPortForwardingDelete(t *testing.T) {
	var deleteCalled bool
	ts := omadaServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/openapi/authorize/token"):
			writeEnvelope(w, 0, "", `{"accessToken":"t1"}`)
		case r.Method == http.MethodDelete && strings.Contains(r.URL.Path, "/nat/port-forwardings/pf-1"):
			deleteCalled = true
			writeEnvelope(w, 0, "", `{}`)
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/nat/port-forwardings"):
			writeEnvelope(w, 0, "", `{"totalRows":1,"data":[{"id":"pf-1","name":"test-rule","status":true,"externalPort":"8443","forwardIp":"10.0.40.10","forwardPort":"443","protocol":1,"interfaceWanPortId":["0"]}]}`)
		case strings.Contains(r.URL.Path, "/sites"):
			writeEnvelope(w, 0, "", `{"totalRows":1,"data":[{"siteId":"s1","name":"HQ"}]}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	p := &OmadaProvider{}
	res, err := p.ApplyNat(context.Background(), providers.NatApplyRequest{
		Operation: "port_forward",
		Action:    "delete",
		RuleUUID:  "pf-1",
		DryRun:    false,
	}, providers.ImportOptions{Host: ts.URL, ClientID: "admin", ClientSecret: "pw", Site: "HQ", SkipTLSVerify: true})
	if err != nil {
		t.Fatalf("ApplyNat: %v", err)
	}
	if !deleteCalled {
		t.Error("delete was not called")
	}
	if res.Outcome != "deleted" {
		t.Errorf("outcome = %q, want deleted", res.Outcome)
	}
	if res.RuleUUID != "pf-1" {
		t.Errorf("ruleUUID = %q, want pf-1", res.RuleUUID)
	}
}

// TestApplyNatPortForwardingToggle verifies that port-forwarding toggle flips the enabled status.
func TestApplyNatPortForwardingToggle(t *testing.T) {
	var toggledRule map[string]interface{}
	ts := omadaServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/openapi/authorize/token"):
			writeEnvelope(w, 0, "", `{"accessToken":"t1"}`)
		case r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/nat/port-forwardings/pf-1"):
			var rule map[string]interface{}
			if err := json.NewDecoder(r.Body).Decode(&rule); err != nil {
				t.Errorf("decoding toggle request: %v", err)
			}
			toggledRule = rule
			writeEnvelope(w, 0, "", `{}`)
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/nat/port-forwardings"):
			writeEnvelope(w, 0, "", `{"totalRows":1,"data":[{"id":"pf-1","name":"test-rule","status":true,"externalPort":"8443","forwardIp":"10.0.40.10","forwardPort":"443","protocol":1,"interfaceWanPortId":["0"]}]}`)
		case strings.Contains(r.URL.Path, "/sites"):
			writeEnvelope(w, 0, "", `{"totalRows":1,"data":[{"siteId":"s1","name":"HQ"}]}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	p := &OmadaProvider{}
	res, err := p.ApplyNat(context.Background(), providers.NatApplyRequest{
		Operation: "port_forward",
		Action:    "toggle",
		RuleUUID:  "pf-1",
		DryRun:    false,
	}, providers.ImportOptions{Host: ts.URL, ClientID: "admin", ClientSecret: "pw", Site: "HQ", SkipTLSVerify: true})
	if err != nil {
		t.Fatalf("ApplyNat: %v", err)
	}
	if res.Outcome != "toggled" {
		t.Errorf("outcome = %q, want toggled", res.Outcome)
	}
	if status, ok := toggledRule["status"].(bool); !ok || status != false {
		t.Errorf("toggled rule status = %v, want false (was true)", toggledRule["status"])
	}
}

// TestApplyNatOneToOneRefuses pins the refusal for one-to-one NAT, which
// requires separate hardware verification.
func TestApplyNatOneToOneRefuses(t *testing.T) {
	ts := omadaServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/openapi/authorize/token"):
			writeEnvelope(w, 0, "", `{"accessToken":"t1"}`)
		case r.Method != http.MethodGet:
			t.Errorf("one-to-one NAT apply must not issue writes, saw %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusForbidden)
		case strings.Contains(r.URL.Path, "/nat/one-to-one-nat"):
			writeEnvelope(w, 0, "", `{"totalRows":0,"data":[]}`)
		case strings.Contains(r.URL.Path, "/sites"):
			writeEnvelope(w, 0, "", `{"totalRows":1,"data":[{"siteId":"s1","name":"HQ"}]}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	p := &OmadaProvider{}
	res, err := p.ApplyNat(context.Background(), providers.NatApplyRequest{
		Operation: "one_to_one",
		Action:    "create",
		DryRun:    false,
		Spec: providers.NatRuleSpec{
			Target:      "10.0.40.10",
			Destination: "203.0.113.10",
		},
	}, providers.ImportOptions{Host: ts.URL, ClientID: "admin", ClientSecret: "pw", Site: "HQ", SkipTLSVerify: true})
	if err != nil {
		t.Fatalf("ApplyNat: %v", err)
	}
	if res.Outcome != "refused" {
		t.Errorf("outcome = %q, want refused", res.Outcome)
	}
	if len(res.Warnings) == 0 || !strings.Contains(res.Warnings[0], "verification") {
		t.Errorf("expected verification warning, got %v", res.Warnings)
	}
}

// TestPlanNatRejectsUnknownOperation pins the request validation: an
// unsupported collection is an actionable error, not a refusal with
// evidence.
func TestPlanNatRejectsUnknownOperation(t *testing.T) {
	p := &OmadaProvider{}
	if _, err := p.PlanNat(context.Background(), providers.NatApplyRequest{Operation: "bogus"}, providers.ImportOptions{}); err == nil {
		t.Error("an unknown operation must be rejected")
	}
}

// TestNatWriteSurfaceDocumentsTheGap asserts the single source of truth
// for the write-surface explanation, so docs and tool output cannot drift.
func TestNatWriteSurfaceDocumentsTheGap(t *testing.T) {
	s := NatWriteSurface()
	if !strings.Contains(s, "Open API") {
		t.Errorf("the write-surface note should name the Open API: %q", s)
	}
}

// TestOmadaNatValidationMatrix pins the full request validation matrix
// (#139): the operation set (no source_nat), the action set, the
// per-action rule-uuid requirement, and the toggle port-forward-only rule.
func TestOmadaNatValidationMatrix(t *testing.T) {
	cases := []struct {
		name string
		req  providers.NatApplyRequest
		want string // "" = accepted
	}{
		{"create port_forward", providers.NatApplyRequest{Operation: "port_forward", Action: "create"}, ""},
		{"create one_to_one default action", providers.NatApplyRequest{Operation: "one_to_one"}, ""},
		{"source_nat is opnsense-only", providers.NatApplyRequest{Operation: "source_nat"}, "one_to_one"},
		{"unknown operation", providers.NatApplyRequest{Operation: "bogus"}, "one_to_one"},
		{"update requires uuid", providers.NatApplyRequest{Operation: "port_forward", Action: "update"}, "rule_uuid"},
		{"delete requires uuid", providers.NatApplyRequest{Operation: "port_forward", Action: "delete"}, "rule_uuid"},
		{"toggle requires uuid", providers.NatApplyRequest{Operation: "port_forward", Action: "toggle"}, "rule_uuid"},
		{"toggle is port_forward-only", providers.NatApplyRequest{Operation: "one_to_one", Action: "toggle", RuleUUID: "pf-1"}, "port_forward"},
		{"unknown action", providers.NatApplyRequest{Operation: "port_forward", Action: "bogus"}, "toggle"},
		{"update with uuid accepted", providers.NatApplyRequest{Operation: "one_to_one", Action: "update", RuleUUID: "o1"}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateOmadaNatRequest(tc.req)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("expected acceptance, got %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected an error naming %q, got %v", tc.want, err)
			}
		})
	}
}

// TestPlanNatOneToOneReadsCollection pins the one-to-one branch of the
// HOLD evidence: the plan refuses with the collection's current rules
// as before-evidence.
func TestPlanNatOneToOneReadsCollection(t *testing.T) {
	var writes []string
	ts := omadaServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/openapi/authorize/token"):
			writeEnvelope(w, 0, "", `{"accessToken":"t1"}`)
		case r.Method != http.MethodGet:
			writes = append(writes, r.Method+" "+r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		case strings.Contains(r.URL.Path, "/nat/one-to-one-nat"):
			writeEnvelope(w, 0, "", `{"totalRows":1,"data":[{"id":"o-1","name":"binat","status":true,"internalIp":"10.0.40.10","externalIp":"203.0.113.20","dmz":false,"description":"srv"}]}`)
		case strings.Contains(r.URL.Path, "/sites"):
			writeEnvelope(w, 0, "", `{"totalRows":1,"data":[{"siteId":"s1","name":"HQ"}]}`)
		case strings.Contains(r.URL.Path, "/devices"):
			writeEnvelope(w, 0, "", `{"totalRows":0,"data":[]}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	p := &OmadaProvider{}
	plan, err := p.PlanNat(context.Background(), providers.NatApplyRequest{
		Operation: "one_to_one",
		Action:    "create",
		Spec:      providers.NatRuleSpec{Target: "10.0.40.10", Protocol: "tcp"},
	}, providers.ImportOptions{Host: ts.URL, ClientID: "admin", ClientSecret: "pw", Site: "HQ", SkipTLSVerify: true})
	if err != nil {
		t.Fatalf("PlanNat: %v", err)
	}
	if plan.Outcome != "refused" || !strings.Contains(plan.Before, "o-1") {
		t.Errorf("one-to-one plan should refuse with the collection as evidence, got %+v", plan)
	}
	if !strings.Contains(strings.Join(plan.Endpoints, ","), "one-to-one-nat") {
		t.Errorf("the evidence path should name the one-to-one read endpoint, got %v", plan.Endpoints)
	}
	if len(writes) > 0 {
		t.Errorf("PlanNat must issue zero writes, saw %v", writes)
	}
}

// TestPlanNatErrorPaths pins the honest error handling: a controller
// that fails the login surfaces as an error, not a refusal with
// fabricated evidence (#139's failures-are-honest exit).
func TestPlanNatErrorPaths(t *testing.T) {
	ts := omadaServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/openapi/authorize/token"):
			writeEnvelope(w, -1001, "bad credentials", "null")
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	p := &OmadaProvider{}
	_, err := p.PlanNat(context.Background(), providers.NatApplyRequest{Operation: "port_forward"},
		providers.ImportOptions{Host: ts.URL, ClientID: "admin", ClientSecret: "wrong", SkipTLSVerify: true})
	if err == nil {
		t.Fatal("a failed login must surface as an error, not a refusal")
	}
}

func TestNATComparisonReconcilesOperatorWrite(t *testing.T) {
	var ruleSaved atomic.Bool
	var reads, writes atomic.Int32
	ts := omadaServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/openapi/authorize/token":
			writeEnvelope(w, 0, "", `{"accessToken":"fixture"}`)
		case r.Method != http.MethodGet:
			writes.Add(1)
			http.NotFound(w, r)
		case strings.HasSuffix(r.URL.Path, "/port-forwardings"):
			reads.Add(1)
			response := `{"totalRows":0,"data":[]}`
			if ruleSaved.Load() {
				response = `{"totalRows":1,"data":[{"id":"web","externalPort":"440-445","protocol":1,"interfaceWanPortId":["wan"],"limitedAddresses":["trusted"],"from":1}]}`
			}
			writeEnvelope(w, 0, "", response)
		case strings.HasSuffix(r.URL.Path, "/one-to-one-nat"):
			writeEnvelope(w, 0, "", `{"totalRows":1,"data":[{"id":"one","internalIp":"192.0.2.10","externalIp":"192.0.2.4","interfaceIds":["wan"]}]}`)
		case strings.HasSuffix(r.URL.Path, "/internet/basic-info"):
			writeEnvelope(w, 0, "", `{"portList":[{"portId":"0","portMode":0,"name":"WAN1"},{"portId":"1","portMode":1,"name":"LAN1"}]}`)
		case strings.HasSuffix(r.URL.Path, "/sites"):
			writeEnvelope(w, 0, "", `{"totalRows":1,"data":[{"siteId":"fixture","name":"example"}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	opts := providers.ImportOptions{Host: ts.URL, ClientID: "fixture", ClientSecret: "fixture", Site: "example", SkipTLSVerify: true}
	p := &OmadaProvider{}
	req := providers.NatApplyRequest{Operation: "port_forward", Spec: providers.NatRuleSpec{Port: "443", Target: "192.0.2.10", Protocol: "tcp"}, DryRun: true}
	first, err := p.PlanNat(t.Context(), req, opts)
	if err != nil || first.Comparison.Observation != "no_candidate_reported" || first.Comparison.Method != "POST" {
		t.Fatalf("first read: %+v %v", first, err)
	}
	// The operator's controller timed out after saving the rule. The next apply must inspect the committed state.
	ruleSaved.Store(true)
	second, err := p.ApplyNat(t.Context(), req, opts)
	if err != nil || len(second.Comparison.Candidates) != 1 || second.Comparison.Candidates[0] != "web" || second.Comparison.Observation != "inspect_candidate" || !strings.Contains(second.Before, "interfaceWanPortId") || second.Before != second.After || reads.Load() != 2 || writes.Load() != 0 {
		t.Fatalf("reconciliation: %+v %v", second, err)
	}
	req.Operation = "one_to_one"
	req.Action = "delete"
	req.RuleUUID = "one"
	one, err := p.PlanNat(t.Context(), req, opts)
	if err != nil || one.Comparison.Method != "DELETE" || len(one.Comparison.Candidates) != 1 || !strings.Contains(one.Before, "interfaceIds") {
		t.Fatalf("one-to-one: %+v %v", one, err)
	}
}

func TestNATConflictCandidates(t *testing.T) {
	for _, tc := range []struct {
		left, right string
		want        bool
	}{{"53", "53", true}, {"80", "443", false}, {"60-80", "80-100", true}, {"ports", "443", true}, {"0", "443", true}, {"65536", "53", true}, {"90-80", "53", true}} {
		if got := portsMayOverlap(tc.left, tc.right); got != tc.want {
			t.Errorf("%s and %s: %v", tc.left, tc.right, got)
		}
	}
	if protocolsMayOverlap("udp", "TCP") || protocolsMayOverlap("tcp", "UDP") || !protocolsMayOverlap("udp", "ALL") || !protocolsMayOverlap("", "UDP") {
		t.Fatal("protocol overlap")
	}
	for _, a := range []string{"create", "update", "toggle"} {
		r := providers.NatApplyRequest{Action: a, Operation: "port_forward", Spec: providers.NatRuleSpec{Label: "web"}, RuleUUID: "selected"}
		c := newNATComparison(r)
		considerCandidate(&c, r, "other", "other", false)
		if len(c.Candidates) != 0 {
			t.Fatal("unrelated rule")
		}
		considerCandidate(&c, r, "selected", "web", false)
		considerCandidate(&c, r, "selected", "web", false)
		if c.Observation != "ambiguous_candidates" {
			t.Fatal("duplicate identity", c)
		}
	}
}
