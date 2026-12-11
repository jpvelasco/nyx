package omada

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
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

// SetClientFixedAddress updates a client's per-client fixed-address setting.
// Uses the Open API v1 northbound endpoint documented at:
// https://omada-northbound-docs-alpha.tplinkcloud.com/guides/account-level-access-guide
//
// Path: PATCH /openapi/v1/{omadacId}/network/sites/{siteId}/cmd/clients/{clientMac}/update-ipSetting
// Operation: modifyClientIpSetting (6.3), setClientIpSetting (6.4+)
// Permission: Site Clients Manager Modify
func (c *Client) SetClientFixedAddress(ctx context.Context, siteID, clientMAC string, setting ClientFixedAddress) error {
	addr, err := net.ParseMAC(clientMAC)
	if err != nil || len(addr) != 6 {
		return errors.New("client MAC must be a 48-bit MAC address")
	}
	
	// Build the command path: network/sites/{siteId}/cmd/clients/{clientMac}/update-ipSetting
	// Note: 6.3 uses update-ipSetting, 6.4+ uses set-ip-setting
	path := "network/sites/" + url.PathEscape(siteID) + "/cmd/clients/" + dashMAC(addr.String()) + "/update-ipSetting"
	
	payload := struct {
		UseFixedAddr *bool  `json:"useFixedAddr"`
		NetID        string `json:"netId,omitempty"`
		IP           string `json:"ip,omitempty"`
	}{
		UseFixedAddr: setting.UseFixedAddr,
		NetID:        setting.NetworkID,
		IP:           setting.IP,
	}
	
	if err := c.patch(ctx, path, payload, nil); err != nil {
		return fmt.Errorf("setting client fixed-address: %w", err)
	}
	return nil
}
