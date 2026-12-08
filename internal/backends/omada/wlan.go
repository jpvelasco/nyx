package omada

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// WLANGroup is a site WLAN group (Open API 6.2.14 sites/{id}/wlan-groups).
type WLANGroup struct {
	ID   string `json:"id,omitempty"`
	Name string `json:"name"`
}

// SSID is a site SSID (Open API 6.2.14 sites/{id}/ssids).
type SSID struct {
	ID          string `json:"id,omitempty"`
	Name        string `json:"name"`
	SSID        string `json:"ssid"`
	Enabled     bool   `json:"enable"`
	WLANGroupID string `json:"wlanGroupId,omitempty"`
	VLANID      int    `json:"vlanId,omitempty"`
	Security    string `json:"security,omitempty"`
	Band        string `json:"band,omitempty"`
}

// SSIDWrite is the create/update payload.
type SSIDWrite struct {
	Name        string `json:"name"`
	SSID        string `json:"ssid"`
	Enabled     bool   `json:"enable"`
	WLANGroupID string `json:"wlanGroupId,omitempty"`
	VLANID      int    `json:"vlanId,omitempty"`
	Security    string `json:"security,omitempty"`
	Band        string `json:"band,omitempty"`
}

// GetWLANGroups lists site WLAN groups. Controllers that reject the legacy
// collection (unsupported request path) are read through the WLAN-scoped
// hierarchy instead; any other failure is reported, not retried elsewhere.
func (c *Client) GetWLANGroups(ctx context.Context, siteID string) ([]WLANGroup, error) {
	rows, _, err := fetchPaged[WLANGroup](ctx, c, wlanGroupsPath(siteID), defaultPageSize)
	if isUnsupportedPath(err) {
		rows, _, err = fetchPaged[WLANGroup](ctx, c, wlansPath(siteID), defaultPageSize)
	}
	if err != nil {
		return nil, fmt.Errorf("fetching WLAN groups: %w", err)
	}
	if rows == nil {
		rows = []WLANGroup{}
	}
	return rows, nil
}

// GetSSIDs lists site SSIDs. On a controller that rejects the legacy
// collection, SSIDs are gathered per WLAN; each keeps the WLAN it was first
// seen under as WLANGroupID and repeats are dropped. A WLAN whose SSIDs
// cannot be read fails the whole read rather than appearing empty.
func (c *Client) GetSSIDs(ctx context.Context, siteID string) ([]SSID, error) {
	rows, _, err := fetchPaged[SSID](ctx, c, ssidsPath(siteID), defaultPageSize)
	if isUnsupportedPath(err) {
		rows, err = c.getSSIDsByWLAN(ctx, siteID)
	}
	if err != nil {
		return nil, fmt.Errorf("fetching SSIDs: %w", err)
	}
	if rows == nil {
		rows = []SSID{}
	}
	return rows, nil
}

func (c *Client) getSSIDsByWLAN(ctx context.Context, siteID string) ([]SSID, error) {
	wlans, _, err := fetchPaged[WLANGroup](ctx, c, wlansPath(siteID), defaultPageSize)
	if err != nil {
		return nil, err
	}
	var out []SSID
	seen := map[string]bool{}
	for _, wlan := range wlans {
		rows, _, err := fetchPaged[SSID](ctx, c, wlanSSIDsPath(siteID, wlan.ID), defaultPageSize)
		if err != nil {
			return nil, fmt.Errorf("WLAN %s: %w", wlan.ID, err)
		}
		for _, ssid := range rows {
			if ssid.ID != "" && seen[ssid.ID] {
				continue
			}
			seen[ssid.ID] = true
			if ssid.WLANGroupID == "" {
				ssid.WLANGroupID = wlan.ID
			}
			out = append(out, ssid)
		}
	}
	return out, nil
}

// isUnsupportedPath reports whether the controller rejected the request
// path itself (error -1600 or HTTP 404), as opposed to a permission,
// transport, or data failure.
func isUnsupportedPath(err error) bool {
	var apiErr *apiError
	return errors.As(err, &apiErr) && (apiErr.ErrorCode == -1600 || apiErr.StatusCode == http.StatusNotFound)
}

// CreateSSID POSTs a new SSID and returns its id.
func (c *Client) CreateSSID(ctx context.Context, siteID string, w SSIDWrite) (string, error) {
	var res struct {
		ID string `json:"id"`
	}
	if err := c.postCreate(ctx, ssidsPath(siteID), w, &res); err != nil {
		return "", fmt.Errorf("creating SSID %q: %w", w.Name, err)
	}
	if res.ID == "" {
		return "", fmt.Errorf("creating SSID %q: controller returned no id", w.Name)
	}
	return res.ID, nil
}

// UpdateSSID PUTs the writable SSID payload.
func (c *Client) UpdateSSID(ctx context.Context, siteID, id string, w SSIDWrite) error {
	if err := c.put(ctx, fmt.Sprintf("sites/%s/ssids/%s", siteID, id), w, nil); err != nil {
		return fmt.Errorf("updating SSID %q: %w", id, err)
	}
	return nil
}

// DeleteSSID deletes a site SSID.
func (c *Client) DeleteSSID(ctx context.Context, siteID, id string) error {
	if err := c.delete(ctx, fmt.Sprintf("sites/%s/ssids/%s", siteID, id)); err != nil {
		return fmt.Errorf("deleting SSID %q: %w", id, err)
	}
	return nil
}

// FindSSID matches by id, name, or broadcast SSID (case-insensitive).
func FindSSID(rows []SSID, name string) (SSID, bool) {
	for _, s := range rows {
		if strings.EqualFold(s.ID, name) || strings.EqualFold(s.Name, name) || strings.EqualFold(s.SSID, name) {
			return s, true
		}
	}
	return SSID{}, false
}

// SSIDMatchesWrite reports whether an existing SSID already has the
// requested broadcast name, enable, VLAN, and security.
// SSIDMatchesWrite reports whether an existing SSID already carries the
// requested configuration. The broadcast SSID and band are compared as
// exact bytes — SSIDs are case-sensitive on the air and band wire values
// are canonical; the security mode is case-insensitive controller
// vocabulary. The administrative name is compared too.
func SSIDMatchesWrite(s SSID, w SSIDWrite) bool {
	return s.SSID == w.SSID &&
		s.Name == w.Name &&
		s.Enabled == w.Enabled &&
		s.VLANID == w.VLANID &&
		s.Band == w.Band &&
		strings.EqualFold(s.Security, w.Security) &&
		(w.WLANGroupID == "" || s.WLANGroupID == w.WLANGroupID)
}

func wlanGroupsPath(siteID string) string {
	return fmt.Sprintf("sites/%s/wlan-groups", siteID)
}

func ssidsPath(siteID string) string {
	return fmt.Sprintf("sites/%s/ssids", siteID)
}

// wlansPath and wlanSSIDsPath are the WLAN-scoped read hierarchy. They are
// read-only: writes keep the legacy ssids collection.
func wlansPath(siteID string) string {
	return fmt.Sprintf("sites/%s/wireless-network/wlans", siteID)
}

func wlanSSIDsPath(siteID, wlanID string) string {
	return fmt.Sprintf("sites/%s/wireless-network/wlans/%s/ssids", siteID, wlanID)
}
