package omada

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Device is one managed device (gateway, switch, or AP) from the site's
// device inventory.
type Device struct {
	Name            string `json:"name"`
	Model           string `json:"model"`
	Type            string `json:"type"` // "gateway" | "switch" | "ap"
	MAC             string `json:"mac"`
	IP              string `json:"ip"`
	FirmwareVersion string `json:"firmwareVersion"`
	NeedUpgrade     bool   `json:"needUpgrade"`
	LatestVersion   string `json:"latestVersion"`
	ShowModel       string `json:"showModel"`
	CompoundModel   string `json:"compoundModel"`

	Status         int `json:"status"`         // Granular status code from census
	StatusCategory int `json:"statusCategory"` // High-level category code from census

	FirmwareStatus   string `json:"-"`
	FirmwareAdvisory string `json:"-"`
}

// IsGateway reports whether the device is the site's managed gateway.
func (d Device) IsGateway() bool { return strings.EqualFold(d.Type, "gateway") }

// IsSwitch reports whether the device is a managed switch.
func (d Device) IsSwitch() bool { return strings.EqualFold(d.Type, "switch") }

// IsAP reports whether the device is a wireless access point.
func (d Device) IsAP() bool { return strings.EqualFold(d.Type, "ap") }

// DeviceCensus is the site's managed devices plus how completely they were
// enumerated. The legacy networks/devices collection can omit device types
// (APs) on some controller variants, so completeness is only claimed once
// the paged grid census has been read and reconciled with it.
type DeviceCensus struct {
	Devices []Device
	// Complete is true when the grid census was read in full.
	Complete bool
	// Gap says why completeness is unproven; empty when Complete.
	Gap string
}

// GetDevices returns the managed devices for a site from the shared census.
func (c *Client) GetDevices(ctx context.Context, siteID string) ([]Device, error) {
	census, err := c.GetDeviceCensus(ctx, siteID)
	return census.Devices, err
}

// GetDeviceCensus reads the legacy device list (a failure there is fatal)
// and unions it by MAC with the paged grid census. A census that cannot be
// read leaves the legacy list in place and marks coverage unverified; it
// never turns into "no devices of that type".
func (c *Client) GetDeviceCensus(ctx context.Context, siteID string) (DeviceCensus, error) {
	devices, _, err := fetchPaged[Device](ctx, c, fmt.Sprintf("sites/%s/networks/devices", siteID), defaultPageSize)
	if err != nil {
		return DeviceCensus{}, fmt.Errorf("getting devices for site %s: %w", siteID, err)
	}
	census := DeviceCensus{Devices: devices, Complete: true}
	rows, _, err := fetchPaged[Device](ctx, c, fmt.Sprintf("sites/%s/grid/devices/upgradeable", siteID), defaultPageSize)
	if err != nil {
		census.Complete = false
		census.Gap = "device census unavailable; devices missing from the legacy list (such as access points) cannot be ruled out"
		if isUnsupportedPath(err) {
			census.Gap = "device census unsupported by this controller; devices missing from the legacy list (such as access points) cannot be ruled out"
		}
	} else {
		census.Devices = mergeDevices(devices, rows)
	}
	now := time.Now()
	for i := range census.Devices {
		device := &census.Devices[i]
		device.Type = strings.ToLower(strings.TrimSpace(device.Type))
		device.FirmwareStatus, device.FirmwareAdvisory = classifyDeviceFirmware(*device, firmwareInfo{Current: device.FirmwareVersion, Latest: device.LatestVersion}, now)
	}
	return census, nil
}

// mergeDevices unions rows into base by normalized MAC. A base row keeps its
// values and only gains fields it lacks; rows without a MAC are kept as-is.
func mergeDevices(base, rows []Device) []Device {
	index := make(map[string]int, len(base))
	for i, d := range base {
		if mac := NormalizeMAC(d.MAC); mac != "" {
			index[mac] = i
		}
	}
	for _, row := range rows {
		mac := NormalizeMAC(row.MAC)
		i, seen := index[mac]
		if mac == "" || !seen {
			if mac != "" {
				index[mac] = len(base)
			}
			base = append(base, row)
			continue
		}
		fillDevice(&base[i], row)
	}
	return base
}

func fillDevice(dst *Device, src Device) {
	for _, f := range []struct{ dst, src *string }{
		{&dst.Name, &src.Name}, {&dst.Model, &src.Model}, {&dst.Type, &src.Type}, {&dst.IP, &src.IP},
		{&dst.FirmwareVersion, &src.FirmwareVersion}, {&dst.LatestVersion, &src.LatestVersion},
		{&dst.ShowModel, &src.ShowModel}, {&dst.CompoundModel, &src.CompoundModel},
	} {
		if strings.TrimSpace(*f.dst) == "" {
			*f.dst = *f.src
		}
	}
	// Preserve status fields from the census row when the base row lacks them.
	if dst.Status == 0 && src.Status != 0 {
		dst.Status = src.Status
	}
	if dst.StatusCategory == 0 && src.StatusCategory != 0 {
		dst.StatusCategory = src.StatusCategory
	}
}

// boundGatewayDevice resolves the managed gateway a network's LAN is bound
// to. Precedence:
//
//  1. MAC — the network's "deviceMac" against a gateway's MAC (authoritative
//     when the field is present).
//  2. IP — the network's gateway address (from "gatewaySubnet") against a
//     gateway's device IP (the management LAN, or a gateway exposed per-VLAN).
//  3. Single-gateway fallback — when the LAN carries no explicit binding and
//     the site has exactly one managed gateway, that device is the only one
//     inter-VLAN traffic can transit.
//
// Omada 6.2.x serves lan-networks rows without deviceMac, and a managed
// gateway's per-VLAN routed addresses do not appear in the device inventory
// (only its management IP does), so on a one-gateway site the fallback is
// the only evidence left that the LAN transits the managed gateway.
// Multi-gateway sites are left unbound rather than guessed.
func boundGatewayDevice(devices []Device, n Network) *Device {
	var gws []Device
	for i := range devices {
		if devices[i].IsGateway() {
			gws = append(gws, devices[i])
		}
	}
	if n.DeviceMac != "" {
		for i := range gws {
			if gws[i].MAC != "" && NormalizeMAC(gws[i].MAC) == NormalizeMAC(n.DeviceMac) {
				return &gws[i]
			}
		}
	}
	if gw := n.Gateway(); gw != "" {
		for i := range gws {
			if gws[i].IP == gw {
				return &gws[i]
			}
		}
	}
	if n.DeviceMac == "" && len(gws) == 1 {
		return &gws[0]
	}
	return nil
}

// GatewayForNetwork returns the managed gateway bound to the given network,
// or nil when the inventory has no gateway or the network is not bound to
// one (e.g. third-party gateway setups).
func GatewayForNetwork(devices []Device, networks []Network, networkID string) *Device {
	for i := range networks {
		if networks[i].ID == networkID {
			return boundGatewayDevice(devices, networks[i])
		}
	}
	return nil
}

// NetworkGatewayMap maps raw network names to the name of the device their
// LAN is bound to. Networks not bound to any inventoried device map to "".
func NetworkGatewayMap(devices []Device, networks []Network) map[string]string {
	out := make(map[string]string, len(networks))
	for _, n := range networks {
		name := ""
		if d := boundGatewayDevice(devices, n); d != nil {
			name = d.Name
		}
		out[n.Name] = name
	}
	return out
}

// NormalizeMAC lowercases and strips all separators (colons, dashes,
// spaces) so 00:11:22:33:44:55, 00-11-22-33-44-55, and space-separated
// forms all compare equal.
func NormalizeMAC(mac string) string {
	mac = strings.ToLower(mac)
	mac = strings.ReplaceAll(mac, ":", "")
	mac = strings.ReplaceAll(mac, "-", "")
	mac = strings.ReplaceAll(mac, " ", "")
	return mac
}

// dashMAC formats a MAC as aa-bb-cc-dd-ee-00 for Open API path segments
// that use dash separators (e.g. the gateway DHCP user list).
func dashMAC(mac string) string {
	n := NormalizeMAC(mac)
	if len(n) != 12 {
		return mac
	}
	var b strings.Builder
	for i := 0; i < 12; i += 2 {
		if i > 0 {
			b.WriteByte('-')
		}
		b.WriteString(n[i : i+2])
	}
	return b.String()
}

// SortedDevices returns a copy of the slice sorted by type (gateway,
// switch, ap, other) then name so inventory output is stable across runs.
func SortedDevices(devices []Device) []Device {
	out := append([]Device(nil), devices...)
	sort.Slice(out, func(i, j int) bool {
		ri, rj := typeRank(out[i].Type), typeRank(out[j].Type)
		if ri != rj {
			return ri < rj
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func typeRank(typ string) int {
	switch strings.ToLower(typ) {
	case "gateway":
		return 0
	case "switch":
		return 1
	case "ap":
		return 2
	default:
		return 3
	}
}
