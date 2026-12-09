package omadaprovider

import (
	"context"
	backend "github.com/jpvelasco/nyx/internal/backends/omada"
	"github.com/jpvelasco/nyx/internal/providers"
	"github.com/jpvelasco/nyx/internal/topology"
	"time"
)

func (*OmadaProvider) ObservePerformance(ctx context.Context, opts providers.ImportOptions, target topology.PerformanceTarget) (topology.PassiveSample, error) {
	s := topology.PassiveSample{Status: "unsupported"}
	c, site, err := openACLSite(ctx, opts)
	if err != nil {
		return s, err
	}
	defer c.EndSession(ctx)
	id := site.EffectiveID()
	switch target.Kind {
	case "switch_port":
		rows, err := c.PortCounters(ctx, id)
		if err != nil {
			return s, err
		}
		for _, r := range rows {
			if r.Port != target.Port || backend.NormalizeMAC(r.SwitchMAC) != backend.NormalizeMAC(target.SwitchMAC) {
				continue
			}
			if s.Status == "available" {
				return topology.PassiveSample{Status: "ambiguous", At: time.Now().UTC()}, nil
			}
			s.Status = "available"
			s.ConfiguredSpeed = r.ConfiguredSpeed
			rt := r.Runtime()
			s.RxBytes, s.TxBytes, s.RxErrors, s.TxErrors = rt.RxBytes, rt.TxBytes, rt.RxErrors, rt.TxErrors
			s.RxRate, s.TxRate, s.LinkUp, s.ObservedMbps = rt.RxRate, rt.TxRate, rt.LinkUp, rt.NegotiatedMbps
		}
	case "channel":
		rows, err := c.ChannelUsage(ctx, id)
		if err != nil {
			return s, err
		}
		for _, r := range rows[target.Band+" channel stat"] {
			if r.Channel == target.Channel && r.Utilization != nil && *r.Utilization >= 0 && *r.Utilization <= 100 {
				s.Status = "available"
				s.Utilization = r.Utilization
				break
			}
		}
		if target.APMAC != "" {
			percent, readErr := c.RadioInterference(ctx, id, target.APMAC, target.Band, target.Channel)
			if readErr == nil && percent != nil {
				s.Interference = percent
				s.Status = "available"
			}
		}
	}
	s.At = time.Now().UTC()
	return s, nil
}
