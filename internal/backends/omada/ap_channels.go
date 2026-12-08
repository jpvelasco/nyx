package omada

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
)

// APChannels reports the observed channels and the controller's candidate list.
type APChannels struct {
	Name              string            `json:"name"`
	MAC               string            `json:"mac"`
	CurrentChannels   map[string]string `json:"current_channels"`
	AvailableChannels json.RawMessage   `json:"available_channels"`
}

// GetAPChannels inventories managed APs using the two supported per-AP reads.
func (c *Client) GetAPChannels(ctx context.Context, siteID string) ([]APChannels, error) {
	window, err := c.APChannelsPage(ctx, siteID, 0, 0)
	return window.Rows, err
}

// APChannelsWindow is a window of AP channel rows. Gap is set when the AP
// enumeration could not be verified complete; an empty Gap means the list
// is the full census.
type APChannelsWindow struct {
	Rows  []APChannels
	Total int
	Gap   string
}

// APChannelsPage fetches per-device details only inside the requested window. Zero limit requests all rows for the CLI.
// Zero APs under an unverified census is an error, never an empty result.
func (c *Client) APChannelsPage(ctx context.Context, siteID string, offset, limit int) (APChannelsWindow, error) {
	census, err := c.GetDeviceCensus(ctx, siteID)
	if err != nil {
		return APChannelsWindow{}, err
	}
	aps := slices.DeleteFunc(SortedDevices(census.Devices), func(d Device) bool { return !d.IsAP() })
	total := len(aps)
	if total == 0 && !census.Complete {
		return APChannelsWindow{}, errors.New("AP enumeration unverified: " + census.Gap)
	}
	start := min(max(offset, 0), total)
	if limit > 0 {
		aps = aps[:start+min(limit, total-start)]
	}
	window := APChannelsWindow{Rows: make([]APChannels, 0, len(aps)-start), Total: total, Gap: census.Gap}
	for _, device := range aps[start:] {
		row, err := c.getAPChannels(ctx, siteID, device)
		if err != nil {
			window.Rows = nil
			return window, err
		}
		window.Rows = append(window.Rows, row)
	}
	return window, nil
}

func (c *Client) getAPChannels(ctx context.Context, siteID string, device Device) (APChannels, error) {
	row := APChannels{Name: device.Name, MAC: device.MAC, CurrentChannels: make(map[string]string)}
	path := fmt.Sprintf("sites/%s/aps/%s", url.PathEscape(siteID), url.PathEscape(dashMAC(device.MAC)))
	var radios map[string]json.RawMessage
	if err := c.get(ctx, path+"/radios", &radios); err != nil {
		return row, fmt.Errorf("getting AP radios for %s: %w", device.MAC, err)
	}
	for band, raw := range radios {
		// Other top-level radio statistics can be scalar values.
		var radio struct {
			ActualChannel string `json:"actualChannel"`
		}
		if json.Unmarshal(raw, &radio) == nil && radio.ActualChannel != "" {
			row.CurrentChannels[band] = radio.ActualChannel
		}
	}
	if err := c.get(ctx, path+"/available-channel", &row.AvailableChannels); err != nil {
		return row, fmt.Errorf("getting available channels for %s: %w", device.MAC, err)
	}
	return row, nil
}
