package omada

import (
	"context"
	"fmt"
)

// DHCPServerInfo is the per-network DHCP pool panel
// (GET sites/{siteId}/networks/{networkId}/dhcp-server-info).
type DHCPServerInfo struct {
	AvailableIPs int
	TotalIPs     int
	Start        string
	End          string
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

type dhcpServerInfoWire struct {
	AvailableIPCount int    `json:"availableIpCount"`
	TotalIPCount     int    `json:"totalIpCount"`
	IPAddrStart      string `json:"ipaddrStart"`
	IPAddrEnd        string `json:"ipaddrEnd"`
}

type dhcpSnoopStatusWire struct {
	// DHCPEnable is the field the controller reports for the site-wide
	// switch; Enable and Status are compatibility aliases kept for responses
	// that carry them instead.
	DHCPEnable *bool `json:"dhcpSnoopEnable"`
	Enable     *bool `json:"enable"`
	Status     *bool `json:"status"`
}

// reported returns the first reported alias, so conflicting aliases resolve
// deterministically instead of OR-ing a disabled explicit setting back to
// enabled through a stale alias. dhcpSnoopEnable wins, then enable, then
// status.
func (w dhcpSnoopStatusWire) reported() (enabled, reported bool) {
	switch {
	case w.DHCPEnable != nil:
		return *w.DHCPEnable, true
	case w.Enable != nil:
		return *w.Enable, true
	case w.Status != nil:
		return *w.Status, true
	}
	return false, false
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
	return &DHCPServerInfo{
		AvailableIPs: raw.AvailableIPCount,
		TotalIPs:     raw.TotalIPCount,
		Start:        raw.IPAddrStart,
		End:          raw.IPAddrEnd,
	}, nil
}

// GetDHCPSnoopStatus returns the site-wide DHCP snooping switch. A disabled
// switch (any reported alias false) is a known state, distinct from the
// setting not being reported at all, which is an error.
func (c *Client) GetDHCPSnoopStatus(ctx context.Context, siteID string) (*DHCPSnoopStatus, error) {
	var raw dhcpSnoopStatusWire
	if err := c.get(ctx, fmt.Sprintf("sites/%s/dhcpSnoops/status", siteID), &raw); err != nil {
		return nil, fmt.Errorf("getting DHCP snooping status for site %s: %w", siteID, err)
	}
	enabled, reported := raw.reported()
	if !reported {
		return nil, fmt.Errorf("DHCP snooping setting was not reported")
	}
	return &DHCPSnoopStatus{Enabled: enabled}, nil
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
