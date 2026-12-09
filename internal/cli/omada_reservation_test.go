package cli

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/jpvelasco/nyx/internal/testutil"
)

// reservationFakeController serves one client with a fixed address on a
// network with Omada-served DHCP, using synthetic selectors only.
func reservationFakeController(t *testing.T) *httptest.Server {
	t.Helper()
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ok := func(result string) { testutil.WriteBody(w, `{"errorCode":0,"msg":"","result":`+result+`}`) }
		switch strings.TrimPrefix(r.URL.Path, "/openapi/v1/abc123/sites/s1/") {
		case "/api/info":
			ok(`{"controllerVer":"6.4.5.1","apiVer":"2.0","omadacId":"abc123","configured":true}`)
		case "/openapi/authorize/token":
			ok(`{"accessToken":"tok"}`)
		case "/openapi/v1/abc123/sites":
			ok(`{"totalRows":1,"data":[{"id":"s1","name":"HQ"}]}`)
		case "clients/02-aa-bb-cc-dd-01", "clients/02-AA-BB-CC-DD-01":
			ok(`{"ipSetting":{"useFixedAddr":true,"netId":"n2","ip":"10.0.60.20"}}`)
		case "lan-networks":
			ok(`{"totalRows":1,"data":[{"id":"n2","name":"servers","vlan":60,"gatewaySubnet":"10.0.60.1/24","dhcpSettingsVO":{"enable":true}}]}`)
		case "networks/client", "setting/service/dhcp/user-list":
			ok(`{"totalRows":0,"data":[]}`)
		default:
			t.Errorf("unexpected route %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(ts.Close)
	return ts
}

func TestClientReservationCommandsPrintResults(t *testing.T) {
	saveRestoreOmadaExtGlobals(t)
	ts := reservationFakeController(t)

	cases := []struct {
		name string
		cmd  *cobra.Command
		set  func(*cobra.Command)
		want []string
	}{
		{"read", buildOmadaClientReservationCmd(), func(c *cobra.Command) { _ = c.Flags().Set("client-mac", "02:aa:bb:cc:dd:01") }, []string{`"use_fixed_addr": true`, `"network_name": "servers"`, `"state_token"`}},
		{"plan", buildOmadaPlanClientReservationCmd(), setReservationFlags, []string{`"action": "unchanged"`, `"other_reservations"`}},
		{"apply dry-run", buildOmadaApplyClientReservationCmd(), setReservationFlags, []string{`"outcome": "unchanged"`, `"dry_run": true`}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.set(tc.cmd)
			// Building a command resets the shared flag variables, so connect after it.
			providerHost, providerClientID, providerClientSecret, providerSkipTLS = ts.URL, "k", "s", true
			out := captureStdout(func() {
				if err := tc.cmd.RunE(tc.cmd, nil); err != nil {
					t.Fatalf("%s: %v", tc.name, err)
				}
			})
			for _, want := range tc.want {
				if !strings.Contains(out, want) {
					t.Errorf("%s output missing %q:\n%s", tc.name, want, out)
				}
			}
		})
	}
}

func TestClientReservationCommandsSurfaceServiceErrors(t *testing.T) {
	saveRestoreOmadaExtGlobals(t)
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/info":
			testutil.WriteBody(w, `{"errorCode":0,"result":{"controllerVer":"6.4.5.1","apiVer":"2.0","omadacId":"abc123","configured":true}}`)
		case "/openapi/authorize/token":
			testutil.WriteBody(w, `{"errorCode":0,"result":{"accessToken":"tok"}}`)
		case "/openapi/v1/abc123/sites":
			testutil.WriteBody(w, `{"errorCode":0,"result":{"totalRows":1,"data":[{"id":"s1","name":"HQ"}]}}`)
		default:
			testutil.WriteBody(w, `{"errorCode":-1005,"msg":"no permission","result":null}`)
		}
	}))
	t.Cleanup(ts.Close)
	for name, cmd := range map[string]*cobra.Command{
		"read":  buildOmadaClientReservationCmd(),
		"plan":  buildOmadaPlanClientReservationCmd(),
		"apply": buildOmadaApplyClientReservationCmd(),
	} {
		setReservationFlags(cmd)
		providerHost, providerClientID, providerClientSecret, providerSkipTLS = ts.URL, "k", "s", true
		if err := cmd.RunE(cmd, nil); err == nil {
			t.Errorf("%s: a controller error must reach the caller", name)
		}
	}
}
