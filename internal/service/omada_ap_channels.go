package service

import (
	"context"

	omadabackend "github.com/jpvelasco/nyx/internal/backends/omada"
)

// ListAPChannels returns current and candidate channels for the site's APs.
func (s *OmadaService) ListAPChannels(ctx context.Context, opts OmadaOptions) ([]omadabackend.APChannels, error) {
	return withSession(s, ctx, opts, func(client *omadabackend.Client, siteID string) ([]omadabackend.APChannels, error) {
		return client.GetAPChannels(ctx, siteID)
	})
}

// APChannelPage returns the requested window and total number of site APs.
type APChannelPage struct {
	Rows   []omadabackend.APChannels `json:"rows"`
	Total  int                       `json:"total"`
	Offset int                       `json:"offset"`
	// Gap is set when AP enumeration could not be verified complete.
	Gap string `json:"gap,omitempty"`
}

func (s *OmadaService) APChannelsPage(ctx context.Context, opts OmadaOptions, offset, limit int, private bool) (APChannelPage, error) {
	return withSession(s, ctx, opts, func(c *omadabackend.Client, siteID string) (APChannelPage, error) {
		window, err := c.APChannelsPage(ctx, siteID, offset, limit)
		if !private {
			for i := range window.Rows {
				window.Rows[i].Name = ""
				window.Rows[i].MAC = ""
			}
		}
		return APChannelPage{Rows: window.Rows, Total: window.Total, Offset: offset, Gap: window.Gap}, err
	})
}
