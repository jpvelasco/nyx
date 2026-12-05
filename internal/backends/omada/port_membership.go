package omada

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"slices"
)

type SwitchNetworkDetail struct {
	ID          string
	Isolation   *bool
	NativePorts []int
	TagPorts    []int
	UntagPorts  []int
}

type PortMembership struct {
	Native          string
	Tagged          []string
	Untagged        []string
	Source          string
	SwitchIsolation map[string]bool
}

func (port SwitchPort) CurrentMembership(profiles []LanProfile) *PortMembership {
	if port.Membership != nil {
		return port.Membership
	}
	return EffectivePortMembership(port, profiles, nil)
}

func EffectivePortMembership(port SwitchPort, profiles []LanProfile, details []SwitchNetworkDetail) *PortMembership {
	if port.ProfileOverrideKnown && !port.ProfileOverride {
		for _, profile := range profiles {
			if profile.ID == port.ProfileID && profile.ID != "" && profile.NativeNetworkID != "" &&
				profile.TagNetworkIDs != nil && profile.UntagNetworkIDs != nil &&
				(port.NativeNetworkID == "" || port.NativeNetworkID == profile.NativeNetworkID) {
				membership := &PortMembership{Native: profile.NativeNetworkID, Tagged: append([]string{}, profile.TagNetworkIDs...), Untagged: append([]string{}, profile.UntagNetworkIDs...), Source: "bound profile"}
				if validPortMembership(port, membership) {
					return membership
				}
			}
		}
		return nil
	}
	if len(details) == 0 {
		return nil
	}
	membership := &PortMembership{Tagged: []string{}, Untagged: []string{}, Source: "switch networks"}
	seen := map[string]bool{}
	for _, row := range details {
		if row.ID == "" || seen[row.ID] || row.NativePorts == nil || row.TagPorts == nil || row.UntagPorts == nil {
			return nil
		}
		seen[row.ID] = true
		native := slices.Contains(row.NativePorts, port.Port)
		tagged := slices.Contains(row.TagPorts, port.Port)
		untagged := slices.Contains(row.UntagPorts, port.Port)
		if native {
			if membership.Native != "" {
				return nil
			}
			membership.Native = row.ID
		}
		if tagged {
			membership.Tagged = append(membership.Tagged, row.ID)
		}
		if untagged {
			membership.Untagged = append(membership.Untagged, row.ID)
		}
		if row.Isolation != nil && (native || tagged || untagged) {
			if membership.SwitchIsolation == nil {
				membership.SwitchIsolation = map[string]bool{}
			}
			membership.SwitchIsolation[row.ID] = *row.Isolation
		}
	}
	if !validPortMembership(port, membership) {
		return nil
	}
	return membership
}

func validPortMembership(port SwitchPort, membership *PortMembership) bool {
	if port.Port <= 0 || membership.Native == "" || (port.NativeNetworkID != "" && port.NativeNetworkID != membership.Native) ||
		slices.Contains(membership.Tagged, membership.Native) {
		return false
	}
	for _, id := range membership.Tagged {
		if slices.Contains(membership.Untagged, id) {
			return false
		}
	}
	return true
}

// PopulatePortMembership resolves overrides once per switch. Unsupported or
// incomplete detail responses leave overridden membership unknown.
func (c *Client) PopulatePortMembership(ctx context.Context, siteID string, ports []SwitchPort, profiles []LanProfile) {
	details := map[string][]SwitchNetworkDetail{}
	for _, port := range ports {
		key := NormalizeMAC(port.SwitchMAC)
		if (port.ProfileOverrideKnown && !port.ProfileOverride) || key == "" {
			continue
		}
		if _, ok := details[key]; !ok {
			details[key], _ = c.GetSwitchNetworkDetails(ctx, siteID, port.SwitchMAC)
		}
	}
	for i := range ports {
		ports[i].Membership = EffectivePortMembership(ports[i], profiles, details[NormalizeMAC(ports[i].SwitchMAC)])
	}
}

func (c *Client) GetSwitchNetworkDetails(ctx context.Context, siteID, switchMAC string) ([]SwitchNetworkDetail, error) {
	mac, err := net.ParseMAC(dashMAC(switchMAC))
	if err != nil || len(mac) != 6 {
		return nil, fmt.Errorf("invalid switch MAC")
	}
	type portLists struct {
		NativePorts []int    `json:"nativePorts"`
		TagPorts    []int    `json:"tagPorts"`
		UntagPorts  []int    `json:"untagPorts"`
		NativeLags  []int    `json:"nativeLags"`
		TagLags     []int    `json:"tagLags"`
		UntagLags   []int    `json:"untagLags"`
		NativeStack []string `json:"nativeStPorts"`
		TagStack    []string `json:"tagStPorts"`
		UntagStack  []string `json:"untagStPorts"`
	}
	response, total, err := fetchPaged[struct {
		ID        string     `json:"id"`
		Isolation *bool      `json:"isolation"`
		PortInfo  *portLists `json:"portLagNetworkInfo"`
	}](ctx, c, fmt.Sprintf("sites/%s/switches/%s/networks-detail", url.PathEscape(siteID), dashMAC(mac.String())), defaultPageSize)
	if err != nil {
		return nil, err
	}
	if total != len(response) {
		return nil, fmt.Errorf("incomplete switch network details")
	}
	rows := make([]SwitchNetworkDetail, 0, len(response))
	for _, row := range response {
		p := row.PortInfo
		if p == nil || len(p.NativeLags)+len(p.TagLags)+len(p.UntagLags)+len(p.NativeStack)+len(p.TagStack)+len(p.UntagStack) != 0 {
			return nil, fmt.Errorf("switch network membership is incomplete or uses LAG or stack ports")
		}
		rows = append(rows, SwitchNetworkDetail{ID: row.ID, Isolation: row.Isolation, NativePorts: p.NativePorts, TagPorts: p.TagPorts, UntagPorts: p.UntagPorts})
	}
	return rows, nil
}
