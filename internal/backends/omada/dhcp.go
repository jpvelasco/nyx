package omada

import (
	"context"
	"fmt"
)

// DHCPServerInfo is the per-network DHCP pool panel
// (GET sites/{siteId}/networks/{networkId}/dhcp-server-info).
//
// Counters are pointers: nil means the controller did not report the value,
// which is different from a measured zero. Callers must never infer pool
// exhaustion from a nil counter.
type DHCPServerInfo struct {
	AvailableIPs *int
	TotalIPs     *int
	Start        string
	End          string
	Ranges       []DHCPRange
}

// DHCPRange is one address range of a multi-range pool panel.
type DHCPRange struct {
	Start        string
	End          string
	AvailableIPs *int
	TotalIPs     *int
}

// DHCPSnoopStatus is the site-wide DHCP snooping switch
// (GET sites/{siteId}/dhcpSnoops/status).
type DHCPSnoopStatus struct {
	Enabled bool
}

// DHCPSnoopRule is one DHCP snooping rule row.
type DHCPSnoopRule struct {
	ID      string
	Name    string
	Enabled bool
}

// LANMulticastRule is one multicast-filter / snooping-tab row.
type LANMulticastRule struct {
	ID      string
	Name    string
	Enabled bool
}

// dhcpRangeWire is the counter/address block shared by the flat panel and
// each entry of its optional ranges array.
type dhcpRangeWire struct {
	AvailableIPCount *int   `json:"availableIpCount"`
	TotalIPCount     *int   `json:"totalIpCount"`
	IPAddrStart      string `json:"ipaddrStart"`
	IPAddrEnd        string `json:"ipaddrEnd"`
}

type dhcpServerInfoWire struct {
	dhcpRangeWire
	Ranges []dhcpRangeWire `json:"ranges"`
}

// dhcpSnoopStatusWire lists the supported spellings of the switch in
// precedence order: dhcpSnoopEnable (observed on current controllers), then
// the older enable and status aliases.
type dhcpSnoopStatusWire struct {
	DhcpSnoopEnable *bool `json:"dhcpSnoopEnable"`
	Enable          *bool `json:"enable"`
	Status          *bool `json:"status"`
}

type namedToggleRow struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	Status  bool   `json:"status"`
}

// GetDHCPServerInfo returns the pool panel for one LAN (available-IP count).
func (c *Client) GetDHCPServerInfo(ctx context.Context, siteID, networkID string) (*DHCPServerInfo, error) {
	var raw dhcpServerInfoWire
	if err := c.get(ctx, fmt.Sprintf("sites/%s/networks/%s/dhcp-server-info", siteID, networkID), &raw); err != nil {
		return nil, fmt.Errorf("getting DHCP server info for network %s: %w", networkID, err)
	}
	return buildDHCPServerInfo(networkID, raw)
}

// buildDHCPServerInfo resolves the flat counters first and falls back to the
// per-range totals only when every range reports the counter; a range with a
// missing counter leaves the aggregate unknown rather than undercounting.
func buildDHCPServerInfo(networkID string, raw dhcpServerInfoWire) (*DHCPServerInfo, error) {
	info := &DHCPServerInfo{AvailableIPs: raw.AvailableIPCount, TotalIPs: raw.TotalIPCount, Start: raw.IPAddrStart, End: raw.IPAddrEnd}
	if err := checkDHCPCounts(networkID, raw.dhcpRangeWire); err != nil {
		return nil, err
	}
	for _, r := range raw.Ranges {
		if err := checkDHCPCounts(networkID, r); err != nil {
			return nil, err
		}
		info.Ranges = append(info.Ranges, DHCPRange{Start: r.IPAddrStart, End: r.IPAddrEnd, AvailableIPs: r.AvailableIPCount, TotalIPs: r.TotalIPCount})
	}
	if info.AvailableIPs == nil {
		info.AvailableIPs = sumRangeCounts(info.Ranges, func(r DHCPRange) *int { return r.AvailableIPs })
	}
	if info.TotalIPs == nil {
		info.TotalIPs = sumRangeCounts(info.Ranges, func(r DHCPRange) *int { return r.TotalIPs })
	}
	if len(info.Ranges) == 1 && info.Start == "" && info.End == "" {
		info.Start, info.End = info.Ranges[0].Start, info.Ranges[0].End
	}
	return info, nil
}

func checkDHCPCounts(networkID string, r dhcpRangeWire) error {
	if (r.AvailableIPCount != nil && *r.AvailableIPCount < 0) || (r.TotalIPCount != nil && *r.TotalIPCount < 0) {
		return fmt.Errorf("DHCP server info for network %s has a negative address count: the controller response is malformed", networkID)
	}
	return nil
}

// sumRangeCounts totals one counter across ranges, or returns nil when there
// are no ranges or any range omits it.
func sumRangeCounts(ranges []DHCPRange, pick func(DHCPRange) *int) *int {
	if len(ranges) == 0 {
		return nil
	}
	sum := 0
	for _, r := range ranges {
		v := pick(r)
		if v == nil {
			return nil
		}
		sum += *v
	}
	return &sum
}

// GetDHCPSnoopStatus returns the site-wide DHCP snooping switch.
func (c *Client) GetDHCPSnoopStatus(ctx context.Context, siteID string) (*DHCPSnoopStatus, error) {
	var raw dhcpSnoopStatusWire
	if err := c.get(ctx, fmt.Sprintf("sites/%s/dhcpSnoops/status", siteID), &raw); err != nil {
		return nil, fmt.Errorf("getting DHCP snooping status for site %s: %w", siteID, err)
	}
	for _, v := range []*bool{raw.DhcpSnoopEnable, raw.Enable, raw.Status} {
		if v != nil {
			return &DHCPSnoopStatus{Enabled: *v}, nil
		}
	}
	return nil, fmt.Errorf("DHCP snooping setting was not reported")
}

// GetDHCPSnoops returns the paged DHCP snooping rule list.
func (c *Client) GetDHCPSnoops(ctx context.Context, siteID string) ([]DHCPSnoopRule, error) {
	return fetchNamedToggles(ctx, c, fmt.Sprintf("sites/%s/dhcpSnoops", siteID),
		fmt.Sprintf("DHCP snooping rules for site %s", siteID),
		func(r namedToggleRow) DHCPSnoopRule {
			return DHCPSnoopRule{ID: r.ID, Name: r.Name, Enabled: r.Enabled || r.Status}
		})
}

// GetLANMulticasts returns the paged multicast-filter / snooping-tab rules.
func (c *Client) GetLANMulticasts(ctx context.Context, siteID string) ([]LANMulticastRule, error) {
	return fetchNamedToggles(ctx, c, fmt.Sprintf("sites/%s/lan-multicasts", siteID),
		fmt.Sprintf("LAN multicast rules for site %s", siteID),
		func(r namedToggleRow) LANMulticastRule {
			return LANMulticastRule{ID: r.ID, Name: r.Name, Enabled: r.Enabled || r.Status}
		})
}

func fetchNamedToggles[T any](ctx context.Context, c *Client, path, wrap string, mapFn func(namedToggleRow) T) ([]T, error) {
	rows, _, err := fetchPaged[namedToggleRow](ctx, c, path, defaultPageSize)
	if err != nil {
		return nil, fmt.Errorf("getting %s: %w", wrap, err)
	}
	out := make([]T, 0, len(rows))
	for _, r := range rows {
		out = append(out, mapFn(r))
	}
	return out, nil
}
