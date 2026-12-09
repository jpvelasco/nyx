package service

import (
	"fmt"
	"time"

	omadabackend "github.com/jpvelasco/nyx/internal/backends/omada"
)

// Runtime statuses for OmadaPortRuntime.
const (
	portRuntimeReported    = "reported"
	portRuntimeUnavailable = "unavailable"
	portRuntimeAmbiguous   = "ambiguous"

	portRuntimeSource = "switch_port_counters"
	portRuntimeCaveat = "controller-cached sample taken at sampled_at, not live telemetry; byte, error and rate values can repeat between reads, so identical values do not prove zero traffic. Compare two reads with path_performance for an interval."
)

// OmadaPortRuntime is the operational view of one port, kept apart from the
// configured speed and duplex on OmadaSwitchPort. Any field the controller did
// not report is omitted rather than defaulted, so a missing value is never
// read as zero, and no rate or delta is derived from a single sample.
type OmadaPortRuntime struct {
	Status         string    `json:"status"`
	Source         string    `json:"source"`
	SampledAt      time.Time `json:"sampled_at"`
	Reason         string    `json:"reason,omitempty"`
	LinkUp         *bool     `json:"link_up,omitempty"`
	NegotiatedMbps *int      `json:"negotiated_mbps,omitempty"`
	RxRateBps      *uint64   `json:"reported_rx_bps,omitempty"`
	TxRateBps      *uint64   `json:"reported_tx_bps,omitempty"`
	RxBytes        *uint64   `json:"rx_bytes,omitempty"`
	TxBytes        *uint64   `json:"tx_bytes,omitempty"`
	RxErrors       *uint64   `json:"rx_errors,omitempty"`
	TxErrors       *uint64   `json:"tx_errors,omitempty"`
	Caveat         string    `json:"caveat"`
}

type portKey struct {
	mac  string
	port int
}

// attachPortRuntime joins counters rows to ports by switch MAC and port. A
// failed read, a missing row or a duplicated row leaves the port with an
// explicit non-reported status instead of failing the listing.
func attachPortRuntime(ports []OmadaSwitchPort, rows []omadabackend.PortCounters, readErr error, at time.Time) {
	byPort := make(map[portKey][]omadabackend.PortCounters)
	for _, r := range rows {
		k := portKey{omadabackend.NormalizeMAC(r.SwitchMAC), r.Port}
		byPort[k] = append(byPort[k], r)
	}
	for i := range ports {
		rt := &OmadaPortRuntime{Source: portRuntimeSource, SampledAt: at, Caveat: portRuntimeCaveat}
		matches := byPort[portKey{omadabackend.NormalizeMAC(ports[i].SwitchMAC), ports[i].Port}]
		switch {
		case readErr != nil:
			rt.Status, rt.Reason = portRuntimeUnavailable, fmt.Sprintf("switch port counters could not be read: %v", readErr)
		case len(matches) == 0:
			rt.Status, rt.Reason = portRuntimeUnavailable, "the controller returned no counters row for this port"
		case len(matches) > 1:
			rt.Status, rt.Reason = portRuntimeAmbiguous, "the controller returned more than one counters row for this port"
		default:
			rt.Status = portRuntimeReported
			v := matches[0].Runtime()
			rt.LinkUp, rt.NegotiatedMbps, rt.RxRateBps, rt.TxRateBps = v.LinkUp, v.NegotiatedMbps, v.RxRate, v.TxRate
			rt.RxBytes, rt.TxBytes, rt.RxErrors, rt.TxErrors = v.RxBytes, v.TxBytes, v.RxErrors, v.TxErrors
		}
		ports[i].Runtime = rt
	}
}
