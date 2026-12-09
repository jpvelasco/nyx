package omada

import (
	"context"
	"fmt"
)

// ClientFixedAddress is a client's per-client fixed-address (DHCP
// reservation) setting from the client detail record. UseFixedAddr is nil
// when the controller did not report it, so absence is not read as "off".
type ClientFixedAddress struct {
	UseFixedAddr *bool
	NetworkID    string
	IP           string
	ServerType   string
	ServerMAC    string
}

type clientIPSettingWire struct {
	IPSetting *struct {
		UseFixedAddr *bool         `json:"useFixedAddr"`
		NetID        string        `json:"netId"`
		IP           string        `json:"ip"`
		ServerType   textOrInteger `json:"serverType"`
		ServerMAC    string        `json:"serverMac"`
	} `json:"ipSetting"`
}

// GetClientFixedAddress reads the per-client fixed-address setting
// (GET sites/{siteId}/clients/{clientMac}). A detail record without an
// ipSetting block yields a zero value with UseFixedAddr nil.
func (c *Client) GetClientFixedAddress(ctx context.Context, siteID, clientMAC string) (ClientFixedAddress, error) {
	path, err := clientDetailPath(siteID, clientMAC)
	if err != nil {
		return ClientFixedAddress{}, err
	}
	var wire clientIPSettingWire
	if err := c.get(ctx, path, &wire); err != nil {
		return ClientFixedAddress{}, fmt.Errorf("reading client fixed-address setting: %w", err)
	}
	if wire.IPSetting == nil {
		return ClientFixedAddress{}, nil
	}
	s := wire.IPSetting
	return ClientFixedAddress{
		UseFixedAddr: s.UseFixedAddr,
		NetworkID:    s.NetID,
		IP:           s.IP,
		ServerType:   string(s.ServerType),
		ServerMAC:    s.ServerMAC,
	}, nil
}
