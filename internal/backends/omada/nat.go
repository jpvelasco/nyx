package omada

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

// PortForwardWAN preserves the WAN bindings that affect a forwarding rule's scope.
type PortForwardWAN struct {
	Interfaces        []string `json:"interfaceWanPortId,omitempty"`
	VirtualInterfaces []string `json:"virtualWanId,omitempty"`
	Addresses         []struct {
		WAN     string `json:"wanId"`
		Address string `json:"ip"`
	} `json:"wanIps,omitempty"`
	HasIPAddress  *bool `json:"existWanIp,omitempty"`
	HasVirtualWAN *bool `json:"existVirtualWan,omitempty"`
}

// PortForwarding is one NAT port-forwarding rule on an Omada gateway
// (GET sites/{siteId}/nat/port-forwardings).
type PortForwarding struct {
	PortForwardWAN
	ID               string   `json:"id"`
	Name             string   `json:"name"`
	Enabled          bool     `json:"status"`
	From             int      `json:"from"` // 0 = anywhere, 1 = limited addresses
	LimitedAddresses []string `json:"limitedAddresses"`
	ExternalPort     string   `json:"externalPort"`
	ForwardIP        string   `json:"forwardIp"`
	ForwardPort      string   `json:"forwardPort"`
	Protocol         string   // "ALL", "TCP" or "UDP" — the wire value is an int (0/1/2)
	DMZ              bool     `json:"dMZ"`
}

// portForwardingRow is the raw wire shape of a port-forwarding entry.
type portForwardingRow struct {
	PortForwardWAN
	ID               string   `json:"id"`
	Name             string   `json:"name"`
	Status           bool     `json:"status"`
	From             int      `json:"from"`
	LimitedAddresses []string `json:"limitedAddresses"`
	ExternalPort     string   `json:"externalPort"`
	ForwardIP        string   `json:"forwardIp"`
	ForwardPort      string   `json:"forwardPort"`
	Protocol         int      `json:"protocol"`
	DMZ              bool     `json:"dMZ"`
}

// natProtocol maps the wire protocol int (0 ALL, 1 TCP, 2 UDP) to a name.
func natProtocol(p int) string {
	switch p {
	case 1:
		return "TCP"
	case 2:
		return "UDP"
	default:
		return "ALL"
	}
}

// GetPortForwardings returns NAT port-forwarding rules for a site.
func (c *Client) GetPortForwardings(ctx context.Context, siteID string) ([]PortForwarding, error) {
	rows, _, err := fetchPaged[portForwardingRow](ctx, c, fmt.Sprintf("sites/%s/nat/port-forwardings", siteID), defaultPageSize)
	if err != nil {
		return nil, fmt.Errorf("could not fetch port-forwardings for site %q: %w", siteID, err)
	}
	pfs := make([]PortForwarding, 0, len(rows))
	for _, r := range rows {
		pfs = append(pfs, PortForwarding{
			PortForwardWAN:   r.PortForwardWAN,
			ID:               r.ID,
			Name:             r.Name,
			Enabled:          r.Status,
			From:             r.From,
			LimitedAddresses: r.LimitedAddresses,
			ExternalPort:     r.ExternalPort,
			ForwardIP:        r.ForwardIP,
			ForwardPort:      r.ForwardPort,
			Protocol:         natProtocol(r.Protocol),
			DMZ:              r.DMZ,
		})
	}
	return pfs, nil
}

// OneToOneNAT is one one-to-one NAT rule on an Omada gateway
// (GET sites/{siteId}/nat/one-to-one-nat).
type OneToOneNAT struct {
	Interfaces  []string `json:"interfaceIds,omitempty"`
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Enabled     bool     `json:"status"`
	InternalIP  string   `json:"internalIp"`
	ExternalIP  string   `json:"externalIp"`
	DMZ         bool     `json:"dmz"`
	Description string   `json:"description"`
}

// GetOneToOneNAT returns one-to-one NAT rules for a site.
func (c *Client) GetOneToOneNAT(ctx context.Context, siteID string) ([]OneToOneNAT, error) {
	rules, _, err := fetchPaged[OneToOneNAT](ctx, c, fmt.Sprintf("sites/%s/nat/one-to-one-nat", siteID), defaultPageSize)
	if err != nil {
		return nil, fmt.Errorf("could not fetch one-to-one NAT rules for site %q: %w", siteID, err)
	}
	return rules, nil
}

// ALGSettings reports which application-layer gateways the Omada gateway NAT
// has enabled (GET sites/{siteId}/nat/alg).
type ALGSettings struct {
	FTP   bool `json:"ftp"`
	H323  bool `json:"h323"`
	PPTP  bool `json:"pptp"`
	SIP   bool `json:"sip"`
	IPsec bool `json:"ipSec"`
}

// portForwardingWrite is the Open API writable payload for port-forwarding rules.
// The controller returns no rule ID on create — reconcile by name after posting.
type portForwardingWrite struct {
	Name            string   `json:"name"`
	Status          bool     `json:"status"`
	ExternalPort    string   `json:"externalPort"`
	ForwardIP       string   `json:"forwardIp"`
	ForwardPort     string   `json:"forwardPort"`
	Protocol        int      `json:"protocol"` // 0=ALL, 1=TCP, 2=UDP
	InterfaceWanIDs []string `json:"interfaceWanPortId"`
	VirtualWanIDs   []string `json:"virtualWanId,omitempty"`
	From            int      `json:"from"` // 0=anywhere, 1=limited
	LimitedAddrs    []string `json:"limitedAddresses,omitempty"`
	DMZ             bool     `json:"dMZ"`
	ExistWanIP      *bool    `json:"existWanIp,omitempty"`
	ExistVirtualWan *bool    `json:"existVirtualWan,omitempty"`
}

func portForwardingToWrite(pf PortForwarding) portForwardingWrite {
	w := portForwardingWrite{
		Name:            pf.Name,
		Status:          pf.Enabled,
		ExternalPort:    pf.ExternalPort,
		ForwardIP:       pf.ForwardIP,
		ForwardPort:     pf.ForwardPort,
		Protocol:        protocolToWire(pf.Protocol),
		InterfaceWanIDs: pf.Interfaces,
		VirtualWanIDs:   pf.VirtualInterfaces,
		From:            pf.From,
		LimitedAddrs:    pf.LimitedAddresses,
		DMZ:             pf.DMZ,
		ExistWanIP:      pf.HasIPAddress,
		ExistVirtualWan: pf.HasVirtualWAN,
	}
	return w
}

// protocolToWire maps protocol names to wire values (0=ALL, 1=TCP, 2=UDP).
func protocolToWire(proto string) int {
	switch strings.ToUpper(proto) {
	case "TCP":
		return 1
	case "UDP":
		return 2
	default:
		return 0
	}
}

// CreatePortForwarding POSTs a new port-forwarding rule to the site's NAT collection.
// Returns the rule ID from the controller's response.
func (c *Client) CreatePortForwarding(ctx context.Context, siteID string, rule PortForwarding) (string, error) {
	var result struct {
		ID string `json:"id"`
	}
	if err := c.postCreate(ctx, fmt.Sprintf("sites/%s/nat/port-forwardings", siteID), portForwardingToWrite(rule), &result); err != nil {
		return "", fmt.Errorf("creating port-forwarding rule: %w", err)
	}
	if result.ID == "" {
		return "", fmt.Errorf("controller did not return rule ID after creating port-forwarding rule %q", rule.Name)
	}
	return result.ID, nil
}

// UpdatePortForwarding PUTs the full writable payload to the rule's item path.
func (c *Client) UpdatePortForwarding(ctx context.Context, siteID, ruleID string, rule PortForwarding) error {
	path := fmt.Sprintf("sites/%s/nat/port-forwardings/%s", siteID, ruleID)
	if err := c.put(ctx, path, portForwardingToWrite(rule), nil); err != nil {
		return fmt.Errorf("updating port-forwarding rule %q: %w", ruleID, err)
	}
	return nil
}

// DeletePortForwarding removes a rule by ID.
func (c *Client) DeletePortForwarding(ctx context.Context, siteID, ruleID string) error {
	path := fmt.Sprintf("sites/%s/nat/port-forwardings/%s", siteID, ruleID)
	if err := c.delete(ctx, path); err != nil {
		return fmt.Errorf("deleting port-forwarding rule %q: %w", ruleID, err)
	}
	return nil
}

// GetALG returns the NAT ALG (application-layer gateway) settings for a site.
func (c *Client) GetALG(ctx context.Context, siteID string) (ALGSettings, error) {
	var raw json.RawMessage
	if err := c.get(ctx, fmt.Sprintf("sites/%s/nat/alg", siteID), &raw); err != nil {
		return ALGSettings{}, fmt.Errorf("could not fetch ALG settings for site %q: %w", siteID, err)
	}
	var alg ALGSettings
	if err := json.Unmarshal(raw, &alg); err != nil {
		return ALGSettings{}, fmt.Errorf("decoding alg response: %w", err)
	}
	return alg, nil
}

// FirewallSettings is the Omada gateway firewall session-timeout and
// connection-configuration block (GET sites/{siteId}/firewall). Timeouts are
// in seconds.
type FirewallSettings struct {
	ICMP           int `json:"icmp"`
	Other          int `json:"other"`
	TCPClose       int `json:"tcpClose"`
	TCPCloseWait   int `json:"tcpCloseWait"`
	TCPEstablished int `json:"tcpEstablished"`
	TCPFinWait     int `json:"tcpFinWait"`
	TCPLastAck     int `json:"tcpLastAck"`
	TCPSynReceive  int `json:"tcpSynReceive"`
	TCPSynSent     int `json:"tcpSynSent"`
	TCPTimeWait    int `json:"tcpTimeWait"`
	UDPOther       int `json:"udpOther"`
	UDPStream      int `json:"udpStream"`

	BroadcastPing    bool `json:"broadcastPing"`
	ReceiveRedirects bool `json:"receiveRedirects"`
	SendRedirects    bool `json:"sendRedirects"`
	SynCookies       bool `json:"synCookies"`
}

// GetFirewallSettings returns the gateway firewall settings for a site.
func (c *Client) GetFirewallSettings(ctx context.Context, siteID string) (FirewallSettings, error) {
	var raw json.RawMessage
	if err := c.get(ctx, fmt.Sprintf("sites/%s/firewall", siteID), &raw); err != nil {
		return FirewallSettings{}, fmt.Errorf("could not fetch firewall settings for site %q: %w", siteID, err)
	}
	var fw FirewallSettings
	if err := json.Unmarshal(raw, &fw); err != nil {
		return FirewallSettings{}, fmt.Errorf("decoding firewall settings response: %w", err)
	}
	return fw, nil
}

// internetBasicInfo is the response shape from GET sites/{siteId}/internet/basic-info.
// The portList array describes each physical port's mode (0=WAN, other=LAN).
// Note: portId is returned as a string by the controller, not an int.
type internetBasicInfo struct {
	PortList []struct {
		PortID   string `json:"portId"`
		PortMode int    `json:"portMode"`
		Name     string `json:"name"`
	} `json:"portList"`
}

// GetWANPorts returns the WAN port IDs for a site by reading internet/basic-info.
// The gateway model determines which ports are WAN vs LAN. Port mode 0 means WAN.
func (c *Client) GetWANPorts(ctx context.Context, siteID string) ([]string, error) {
	var info internetBasicInfo
	if err := c.get(ctx, fmt.Sprintf("sites/%s/internet/basic-info", siteID), &info); err != nil {
		return nil, fmt.Errorf("fetching internet basic-info for site %q: %w", siteID, err)
	}
	var ports []string
	for _, p := range info.PortList {
		if p.PortMode == 0 {
			ports = append(ports, p.PortID)
		}
	}
	if len(ports) == 0 {
		return nil, fmt.Errorf("no WAN ports found on site %q (all ports are LAN mode)", siteID)
	}
	return ports, nil
}
