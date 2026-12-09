package omadaprovider

import (
	"context"
	"strconv"
	"time"

	backend "github.com/jpvelasco/nyx/internal/backends/omada"
	"github.com/jpvelasco/nyx/internal/providers"
	"github.com/jpvelasco/nyx/internal/topology"
)

func (*OmadaProvider) ObserveClient(ctx context.Context, opts providers.ImportOptions, mac string) ([]topology.ClientObservation, []string, error) {
	client, site, err := openACLSite(ctx, opts)
	if err != nil {
		return nil, nil, err
	}
	defer client.EndSession(ctx)
	siteID := site.EffectiveID()
	var facts []topology.ClientObservation
	var gaps []string
	rows, err := client.GetClients(ctx, siteID)
	if err != nil {
		gaps = append(gaps, "client association inventory")
	}
	sampled := client.ControllerNow()
	if sampled.IsZero() {
		sampled = time.Now()
	}
	row := listedClient(rows, mac)
	if row != nil {
		nodes, err := client.GetClientTopology(ctx, siteID, mac)
		if err != nil {
			gaps = append(gaps, "client uplink inventory")
		}
		seen := false
		for _, n := range nodes {
			if n.NodeType != "clientNode" || backend.NormalizeMAC(n.MAC) != backend.NormalizeMAC(mac) {
				continue
			}
			f := associationFact(row, sampled)
			if n.APMAC != "" {
				f.Attachment = topology.ResourceRef{Kind: "ap", Key: backend.NormalizeMAC(n.APMAC)}
				f.Device = n.APName
			} else if n.SwitchMAC != "" {
				f.Port, _ = strconv.Atoi(n.SwitchPort)
				f.Attachment = mapPort(n.SwitchMAC, f.Port)
				f.Device = n.SwitchName
			}
			f.Status = associationStatus(row, f.Attachment.Key != "")
			facts = append(facts, f)
			seen = true
		}
		if !seen {
			facts = append(facts, associationFact(row, sampled))
		}
	}
	history, err := client.GetClientHistory(ctx, siteID, mac)
	if err != nil {
		gaps = append(gaps, "client history")
	}
	for _, h := range history {
		if backend.NormalizeMAC(h.MAC) != backend.NormalizeMAC(mac) {
			continue
		}
		facts = append(facts, topology.ClientObservation{Kind: "history", Status: "historical", Port: h.Port, VLAN: h.VLAN, Device: h.DeviceName, SSID: h.SSID, LastSeen: h.LastSeen})
	}
	return facts, gaps, ctx.Err()
}

func listedClient(rows []backend.ConnectedClient, mac string) *backend.ConnectedClient {
	for i := range rows {
		if backend.NormalizeMAC(rows[i].MAC) == backend.NormalizeMAC(mac) {
			return &rows[i]
		}
	}
	return nil
}

// associationFact is an association that has no resolved attachment yet: the
// client is listed, which says nothing about where it is attached.
func associationFact(row *backend.ConnectedClient, sampled time.Time) topology.ClientObservation {
	return topology.ClientObservation{Kind: "association", Status: "unconfirmed", LastSeen: row.LastSeen, SampledAt: sampled}
}

// associationStatus is "current" only for a resolved managed attachment the
// controller does not contradict. A client the controller reports inactive
// while topology still shows an uplink is "conflicting", not located.
func associationStatus(row *backend.ConnectedClient, attached bool) string {
	switch {
	case !attached:
		return "unconfirmed"
	case row.Active != nil && !*row.Active:
		return "conflicting"
	default:
		return "current"
	}
}
