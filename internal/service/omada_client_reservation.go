package service

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"

	omadabackend "github.com/jpvelasco/nyx/internal/backends/omada"
)

// ReservationNote is attached to every reservation read and plan: a DHCP
// reservation only makes the controller hand out the address; it does not
// configure the host and cannot stop a manually assigned address conflict.
const ReservationNote = "A DHCP reservation does not configure a static address on the host and does not prevent a manually assigned address (for example on a container or VM) from conflicting with it."

// Reservation check statuses.
const (
	reservationPass       = "pass"
	reservationFail       = "fail"
	reservationUnverified = "unverified"
)

// OmadaClientReservation is a client's effective per-client fixed-address
// setting and which network/DHCP server owns it. fixed_address_known is
// false when the controller did not report the setting, which is distinct
// from a reported "not fixed".
type OmadaClientReservation struct {
	ClientMAC         string `json:"client_mac"`
	FixedAddressKnown bool   `json:"fixed_address_known"`
	UseFixedAddr      *bool  `json:"use_fixed_addr,omitempty"`
	IP                string `json:"ip,omitempty"`
	NetworkID         string `json:"network_id,omitempty"`
	NetworkName       string `json:"network_name,omitempty"`
	VLAN              *int   `json:"vlan,omitempty"`
	DHCPServerType    string `json:"dhcp_server_type,omitempty"`
	DHCPServerMAC     string `json:"dhcp_server_mac,omitempty"`
	StateToken        string `json:"state_token"`
	Note              string `json:"note"`
}

// OmadaClientReservationRequest names the intended reservation.
// ExpectedState is the state_token from a prior read or plan; real applies
// require it so a changed setting is never overwritten blindly.
type OmadaClientReservationRequest struct {
	ClientMAC     string
	NetworkID     string
	IP            string
	ExpectedState string
}

// OmadaReservationCheck is one validation outcome.
type OmadaReservationCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

// OmadaClientReservationPlan previews a reservation change.
type OmadaClientReservationPlan struct {
	Action      string                  `json:"action"` // unchanged | create | update | refused
	ClientMAC   string                  `json:"client_mac"`
	NetworkID   string                  `json:"network_id"`
	NetworkName string                  `json:"network_name,omitempty"`
	IP          string                  `json:"ip"`
	Current     *OmadaClientReservation `json:"current"`
	Checks      []OmadaReservationCheck `json:"checks"`
	StateToken  string                  `json:"state_token"`
	Note        string                  `json:"note"`
}

// OmadaClientReservationResult is the apply outcome.
type OmadaClientReservationResult struct {
	Outcome string                      `json:"outcome"`
	DryRun  bool                        `json:"dry_run"`
	Plan    *OmadaClientReservationPlan `json:"plan"`
}

// ErrReservationWriteUnverified is kept for compatibility but is no longer
// returned. The per-client fixed-address write endpoint is now available via
// the northbound Open API: PATCH /openapi/v1/{omadacId}/network/sites/{siteId}/cmd/clients/{clientMac}/update-ipSetting
var ErrReservationWriteUnverified = errors.New("deprecated: reservation writes are now supported via the northbound Open API")

// ClearClientReservation clears a client's fixed-address setting (returns to DHCP).
func (s *OmadaService) ClearClientReservation(ctx context.Context, opts OmadaOptions, clientMAC, expectedState string) (*OmadaClientReservationResult, error) {
	return withSession(s, ctx, opts, func(client *omadabackend.Client, siteID string) (*OmadaClientReservationResult, error) {
		// Read current state to get the state token
		before, err := client.GetClientFixedAddress(ctx, siteID, clientMAC)
		if err != nil {
			return nil, fmt.Errorf("reading current setting: %w", err)
		}
		
		currentToken := reservationStateToken(clientMAC, before)
		
		// If expected-state is provided, verify it matches
		if expectedState != "" && expectedState != currentToken {
			return nil, fmt.Errorf("expected-state %s does not match current state %s; re-read and try again", expectedState, currentToken)
		}
		
		// If already off, return unchanged
		if before.UseFixedAddr == nil || !*before.UseFixedAddr {
			return &OmadaClientReservationResult{
				Outcome: "unchanged",
				DryRun:  false,
			}, nil
		}
		
		// Clear the fixed-address setting
		off := false
		setting := omadabackend.ClientFixedAddress{
			UseFixedAddr: &off,
		}
		if err := client.SetClientFixedAddress(ctx, siteID, clientMAC, setting); err != nil {
			return nil, err
		}
		
		// Authoritative readback
		updated, err := client.GetClientFixedAddress(ctx, siteID, clientMAC)
		if err != nil {
			return nil, fmt.Errorf("reading back after clear: %w", err)
		}
		
		// Verify the clear took effect
		if updated.UseFixedAddr != nil && *updated.UseFixedAddr {
			return nil, fmt.Errorf("readback mismatch: fixed-address still enabled after clear")
		}
		
		return &OmadaClientReservationResult{
			Outcome: "cleared",
			DryRun:  false,
		}, nil
	})
}

func reservationStateToken(mac string, f omadabackend.ClientFixedAddress) string {
	used := "unknown"
	if f.UseFixedAddr != nil {
		used = fmt.Sprint(*f.UseFixedAddr)
	}
	sum := sha256.Sum256([]byte(strings.Join([]string{omadabackend.NormalizeMAC(mac), used, f.NetworkID, f.IP, f.ServerType, f.ServerMAC}, "|")))
	return hex.EncodeToString(sum[:8])
}

func newReservation(mac string, f omadabackend.ClientFixedAddress, networks []omadabackend.Network) *OmadaClientReservation {
	out := &OmadaClientReservation{
		ClientMAC: mac, FixedAddressKnown: f.UseFixedAddr != nil, UseFixedAddr: f.UseFixedAddr,
		IP: f.IP, NetworkID: f.NetworkID, DHCPServerType: f.ServerType, DHCPServerMAC: f.ServerMAC,
		StateToken: reservationStateToken(mac, f), Note: ReservationNote,
	}
	for _, n := range networks {
		if n.ID != "" && n.ID == f.NetworkID {
			vlan := n.VLANID
			out.NetworkName, out.VLAN = n.Name, &vlan
		}
	}
	return out
}

func validReservationMAC(mac string) error {
	if hw, err := net.ParseMAC(mac); err != nil || len(hw) != 6 {
		return errors.New("client_mac must be a 48-bit MAC address")
	}
	return nil
}

// GetClientReservation reads the effective fixed-address setting for one client.
func (s *OmadaService) GetClientReservation(ctx context.Context, opts OmadaOptions, clientMAC string) (*OmadaClientReservation, error) {
	if err := validReservationMAC(clientMAC); err != nil {
		return nil, err
	}
	return withSession(s, ctx, opts, func(client *omadabackend.Client, siteID string) (*OmadaClientReservation, error) {
		f, err := client.GetClientFixedAddress(ctx, siteID, clientMAC)
		if err != nil {
			return nil, err
		}
		networks, err := client.GetNetworks(ctx, siteID)
		if err != nil {
			return nil, err
		}
		return newReservation(clientMAC, f, networks), nil
	})
}

// PlanClientReservation validates a requested reservation and reports what
// would change. It never writes.
func (s *OmadaService) PlanClientReservation(ctx context.Context, opts OmadaOptions, req OmadaClientReservationRequest) (*OmadaClientReservationPlan, error) {
	if err := validReservationMAC(req.ClientMAC); err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.NetworkID) == "" {
		return nil, errors.New("network_id is required")
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(req.IP))
	if err != nil || !addr.Is4() {
		return nil, errors.New("ip must be an IPv4 address")
	}
	return withSession(s, ctx, opts, func(client *omadabackend.Client, siteID string) (*OmadaClientReservationPlan, error) {
		f, err := client.GetClientFixedAddress(ctx, siteID, req.ClientMAC)
		if err != nil {
			return nil, err
		}
		networks, err := client.GetNetworks(ctx, siteID)
		if err != nil {
			return nil, err
		}
		plan := &OmadaClientReservationPlan{
			ClientMAC: req.ClientMAC, NetworkID: req.NetworkID, IP: addr.String(),
			Current: newReservation(req.ClientMAC, f, networks), Note: ReservationNote,
		}
		plan.StateToken = plan.Current.StateToken
		network, checks := checkReservationNetwork(networks, req.NetworkID, addr)
		plan.NetworkName = network.Name
		plan.Checks = append(checks, checkReservationConflicts(ctx, client, siteID, networks, req.ClientMAC, addr))
		plan.Checks = append(plan.Checks, OmadaReservationCheck{
			Name: "other_reservations", Status: reservationUnverified,
			Detail: "reservations held by other clients and controller-specific reserved-address rules are not readable through the verified Open API read path; only observed leases are compared",
		})
		plan.Action = reservationAction(f, req.NetworkID, addr, plan.Checks)
		return plan, nil
	})
}

func reservationAction(f omadabackend.ClientFixedAddress, networkID string, addr netip.Addr, checks []OmadaReservationCheck) string {
	if f.UseFixedAddr != nil && *f.UseFixedAddr && f.NetworkID == networkID && f.IP == addr.String() {
		return "unchanged"
	}
	for _, c := range checks {
		if c.Status == reservationFail {
			return "refused"
		}
	}
	if f.UseFixedAddr != nil && *f.UseFixedAddr {
		return "update"
	}
	return "create"
}

// checkReservationNetwork verifies the network is unique, served by Omada
// DHCP, and contains the requested address as an ordinary host address.
func checkReservationNetwork(networks []omadabackend.Network, networkID string, addr netip.Addr) (omadabackend.Network, []OmadaReservationCheck) {
	var matches []omadabackend.Network
	for _, n := range networks {
		if n.ID == networkID {
			matches = append(matches, n)
		}
	}
	if len(matches) != 1 {
		return omadabackend.Network{}, []OmadaReservationCheck{{Name: "ownership", Status: reservationFail,
			Detail: fmt.Sprintf("network_id matches %d networks, want exactly 1; list networks and use an exact id", len(matches))}}
	}
	n := matches[0]
	checks := []OmadaReservationCheck{reservationDHCPOwnership(n), reservationSubnet(n, addr)}
	return n, checks
}

func reservationDHCPOwnership(n omadabackend.Network) OmadaReservationCheck {
	switch {
	case !n.DHCPKnown:
		return OmadaReservationCheck{Name: "ownership", Status: reservationUnverified, Detail: "the controller did not report whether it serves DHCP on this network"}
	case !n.DHCPEnabled:
		return OmadaReservationCheck{Name: "ownership", Status: reservationFail, Detail: "DHCP is disabled on this Omada network, so Omada does not own DHCP here; reserve the address on the DHCP server that does"}
	}
	return OmadaReservationCheck{Name: "ownership", Status: reservationPass, Detail: "network is served by Omada DHCP"}
}

func reservationSubnet(n omadabackend.Network, addr netip.Addr) OmadaReservationCheck {
	check := OmadaReservationCheck{Name: "subnet", Status: reservationFail}
	gw, err := netip.ParsePrefix(n.GatewaySubnet)
	if err != nil {
		check.Status, check.Detail = reservationUnverified, "the network reports no gateway subnet, so membership cannot be checked"
		return check
	}
	subnet := gw.Masked()
	switch {
	case !subnet.Contains(addr):
		check.Detail = fmt.Sprintf("%s is outside the network subnet %s", addr, subnet)
	case addr == subnet.Addr():
		check.Detail = "the address is the subnet's network address"
	case addr == lastAddr(subnet):
		check.Detail = "the address is the subnet's broadcast address"
	case addr == gw.Addr():
		check.Detail = "the address is the gateway address"
	default:
		check.Status, check.Detail = reservationPass, fmt.Sprintf("%s is a host address inside %s", addr, subnet)
	}
	return check
}

func lastAddr(p netip.Prefix) netip.Addr {
	base := p.Addr().As4()
	var out [4]byte
	binary.BigEndian.PutUint32(out[:], binary.BigEndian.Uint32(base[:])|(uint32(1)<<(32-p.Bits())-1))
	return netip.AddrFrom4(out)
}

// checkReservationConflicts compares the address with other connected
// clients' observed leases.
func checkReservationConflicts(ctx context.Context, client *omadabackend.Client, siteID string, networks []omadabackend.Network, mac string, addr netip.Addr) OmadaReservationCheck {
	check := OmadaReservationCheck{Name: "conflicts", Status: reservationUnverified}
	clients, err := client.GetClients(ctx, siteID)
	if err == nil {
		err = client.EnrichFromDHCP(ctx, siteID, clients, networks)
	}
	if err != nil {
		check.Detail = "observed leases could not be read, so conflicts were not checked"
		return check
	}
	for _, c := range clients {
		if c.IP == addr.String() && omadabackend.NormalizeMAC(c.MAC) != omadabackend.NormalizeMAC(mac) {
			check.Status, check.Detail = reservationFail, fmt.Sprintf("another client (%s) currently holds %s", c.MAC, addr)
			return check
		}
	}
	check.Status, check.Detail = reservationPass, "no other connected client currently holds this address"
	return check
}

// ApplyClientReservation validates and, when a change is needed, enforces
// expected-state protection before performing the write. A request that
// already matches returns "unchanged" without any write.
func (s *OmadaService) ApplyClientReservation(ctx context.Context, opts OmadaOptions, req OmadaClientReservationRequest, dryRun bool) (*OmadaClientReservationResult, error) {
	plan, err := s.PlanClientReservation(ctx, opts, req)
	if err != nil {
		return nil, err
	}
	res := &OmadaClientReservationResult{Outcome: plan.Action, DryRun: dryRun, Plan: plan}
	if plan.Action == "unchanged" || dryRun {
		return res, nil
	}
	if plan.Action == "refused" {
		return nil, fmt.Errorf("reservation refused: %s", failedCheckDetails(plan.Checks))
	}
	if req.ExpectedState == "" {
		return nil, errors.New("expected_state is required for a real apply; pass the state_token from a read or dry-run plan")
	}
	if req.ExpectedState != plan.StateToken {
		return nil, fmt.Errorf("the client's fixed-address setting changed since expected_state %s (now %s); re-run the plan and review before applying", req.ExpectedState, plan.StateToken)
	}
	
	// Perform the write
	return withSession(s, ctx, opts, func(client *omadabackend.Client, siteID string) (*OmadaClientReservationResult, error) {
		// Write the new setting
		enabled := true
		setting := omadabackend.ClientFixedAddress{
			UseFixedAddr: &enabled,
			NetworkID:    req.NetworkID,
			IP:           req.IP,
		}
		if err := client.SetClientFixedAddress(ctx, siteID, req.ClientMAC, setting); err != nil {
			return nil, err
		}
		
		// Authoritative readback
		updated, err := client.GetClientFixedAddress(ctx, siteID, req.ClientMAC)
		if err != nil {
			return nil, fmt.Errorf("reading back after write: %w", err)
		}
		
		// Verify the write took effect
		if updated.UseFixedAddr == nil || !*updated.UseFixedAddr || updated.NetworkID != req.NetworkID || updated.IP != req.IP {
			return nil, fmt.Errorf("readback mismatch: wrote %s/%s, read back %s/%s (useFixedAddr=%v)", req.NetworkID, req.IP, updated.NetworkID, updated.IP, updated.UseFixedAddr)
		}
		
		res.Outcome = plan.Action // "create" or "update"
		return res, nil
	})
}

func failedCheckDetails(checks []OmadaReservationCheck) string {
	var out []string
	for _, c := range checks {
		if c.Status == reservationFail {
			out = append(out, c.Name+": "+c.Detail)
		}
	}
	return strings.Join(out, "; ")
}
