package omadaprovider

import (
	"github.com/jpvelasco/nyx/internal/providers"
	"github.com/jpvelasco/nyx/internal/topology"
	"net/http"
	"slices"
	"strings"
	"testing"
)

func TestClientObservationSources(t *testing.T) {
	mode := "wired"
	const wanted = "02:aa:bb:cc:dd:04"
	ts := omadaServer(t, func(w http.ResponseWriter, r *http.Request) {
		var rows string
		switch path := strings.TrimPrefix(r.URL.Path, "/openapi/v1/abc123/sites/s1/"); path {
		case "/openapi/authorize/token":
			rows = `{"accessToken":"token"}`
		case "/openapi/v1/abc123/sites":
			rows = `[{"id":"s1","name":"fixture"}]`
		case "networks/client":
			rows = `[{"mac":"02:aa:bb:cc:dd:09"},{"mac":"` + wanted + `"}]`
			if mode == "offline" {
				rows = `[]`
			}
		case "clients/02-aa-bb-cc-dd-04/client-link-topology":
			switch mode {
			case "wired":
				rows = `[{"nodeType":"deviceNode"},{"nodeType":"clientNode","clientNode":{"mac":"` + wanted + `","upOswInfo":{"mac":"02:aa:bb:cc:dd:02","port":"8"}}}]`
			case "wireless":
				rows = `[{"nodeType":"clientNode","clientNode":{"mac":"` + wanted + `","upApInfo":{"mac":"02:aa:bb:cc:dd:03"}}}]`
			default:
				w.WriteHeader(http.StatusForbidden)
				return
			}
		case "clients/02-aa-bb-cc-dd-04/client-history":
			rows = `[{"mac":"02:aa:bb:cc:dd:09"},{"mac":"` + wanted + `","ssid":"gaming","lastSeen":10}]`
		default:
			t.Error("unexpected fixture route")
			w.WriteHeader(http.StatusNotFound)
			return
		}
		writeEnvelope(w, 0, "", rows)
	})
	p := &OmadaProvider{}
	opts := providers.ImportOptions{Host: ts.URL, ClientID: "client", ClientSecret: "secret", SkipTLSVerify: true}
	for _, kind := range []string{"wired", "wireless", "unknown", "offline"} {
		mode = kind
		e, gaps, err := p.ObserveClient(t.Context(), opts, wanted)
		if err != nil || !slices.ContainsFunc(e, func(r topology.ClientObservation) bool {
			return r.Kind == "history" && r.Status == "historical" && r.LastSeen == 10
		}) {
			t.Fatal(e, err)
		}
		switch kind {
		case "wired":
			if e[0].Attachment.Kind != "port" || e[0].Port != 8 {
				t.Fatal(e)
			}
		case "wireless":
			if e[0].Attachment.Kind != "ap" {
				t.Fatal(e)
			}
		case "unknown":
			if !slices.Contains(gaps, "client uplink inventory") || e[0].Attachment.Key != "" || e[0].Status != "unconfirmed" {
				t.Fatal(e, gaps)
			}
		case "offline":
			if len(e) != 1 {
				t.Fatal("historical client became current")
			}
		}
	}
}

// TestClientObservationAssociationEvidence pins #423: list presence or a
// cached identity alone never reads as a current association; a current one
// needs a resolved managed attachment and no controller contradiction.
func TestClientObservationAssociationEvidence(t *testing.T) {
	const wanted = "02:aa:bb:cc:dd:04"
	const wired = `{"nodeType":"clientNode","clientNode":{"mac":"` + wanted + `","upOswInfo":{"mac":"02:aa:bb:cc:dd:02","port":"8"}}}`
	for _, tc := range []struct {
		name, row, nodes string
		wantStatus       string
		wantAttachment   bool
		wantLastSeen     int64
	}{
		{"listed with no topology", `{"mac":"` + wanted + `","lastSeen":50}`, `[]`, "unconfirmed", false, 50},
		{"client-only topology", `{"mac":"` + wanted + `","lastSeen":50}`, `[{"nodeType":"clientNode","clientNode":{"mac":"` + wanted + `"}}]`, "unconfirmed", false, 50},
		{"inactive yet still attached", `{"mac":"` + wanted + `","active":false,"lastSeen":50}`, `[` + wired + `]`, "conflicting", true, 50},
		{"attached and active", `{"mac":"` + wanted + `","active":true,"lastSeen":50}`, `[` + wired + `]`, "current", true, 50},
		{"attached with no activity flag", `{"mac":"` + wanted + `"}`, `[` + wired + `]`, "current", true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts := omadaServer(t, func(w http.ResponseWriter, r *http.Request) {
				var rows string
				switch strings.TrimPrefix(r.URL.Path, "/openapi/v1/abc123/sites/s1/") {
				case "/openapi/authorize/token":
					rows = `{"accessToken":"token"}`
				case "/openapi/v1/abc123/sites":
					rows = `[{"id":"s1","name":"fixture"}]`
				case "networks/client":
					rows = `[` + tc.row + `]`
				case "clients/02-aa-bb-cc-dd-04/client-link-topology":
					rows = tc.nodes
				case "clients/02-aa-bb-cc-dd-04/client-history":
					rows = `[{"mac":"` + wanted + `","deviceName":"previous","lastSeen":90}]`
				default:
					t.Error("unexpected fixture route")
					w.WriteHeader(http.StatusNotFound)
					return
				}
				writeEnvelope(w, 0, "", rows)
			})
			e, _, err := (&OmadaProvider{}).ObserveClient(t.Context(), providers.ImportOptions{Host: ts.URL, ClientID: "client", ClientSecret: "secret", SkipTLSVerify: true}, wanted)
			if err != nil {
				t.Fatal(err)
			}
			var assoc *topology.ClientObservation
			for i := range e {
				if e[i].Kind == "association" {
					assoc = &e[i]
				}
			}
			if assoc == nil || assoc.Status != tc.wantStatus || (assoc.Attachment.Key != "") != tc.wantAttachment || assoc.LastSeen != tc.wantLastSeen || assoc.SampledAt.IsZero() {
				t.Fatalf("association = %+v, want %s (attachment %v, last seen %d, sample time set)", assoc, tc.wantStatus, tc.wantAttachment, tc.wantLastSeen)
			}
			hist := slices.IndexFunc(e, func(o topology.ClientObservation) bool { return o.Kind == "history" })
			if hist < 0 || e[hist].Status != "historical" || e[hist].LastSeen != 90 {
				t.Fatalf("history must stay separate and historical: %+v", e)
			}
		})
	}
}
