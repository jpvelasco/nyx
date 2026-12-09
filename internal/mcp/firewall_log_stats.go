package mcp

import (
	"fmt"
	"strings"

	"github.com/jpvelasco/nyx/internal/providers/opnsense"
)

// Safe metadata contract for opnsense_firewall_log_stats. With the default
// metadata_only=true the tool returns aggregate counts only for the "action"
// grouping, under a fixed label set, so no controller string, address, port
// or identity reaches the caller. Every other grouping returns only
// group_count; its labels need the explicit operator opt-in.
const (
	firewallActionGroup = "action"
	firewallOtherBucket = "other"
)

// firewallActionLabels are the only labels the safe path ever emits besides
// firewallOtherBucket.
var firewallActionLabels = []string{"pass", "block", "reject"}

type firewallActionBucket struct {
	Label string `json:"label"`
	Count int    `json:"count"`
}

// firewallActionBuckets folds controller action statistics into the fixed
// label set. Any label outside it (including the controller's own "other"
// bucket, numbers and arbitrary text) is summed into "other" and never echoed.
func firewallActionBuckets(rows []opnsense.FirewallLogStat) ([]firewallActionBucket, error) {
	totals := make(map[string]int, len(firewallActionLabels)+1)
	for _, row := range rows {
		if row.Value < 0 {
			return nil, fmt.Errorf("invalid firewall statistic count: expected a non-negative number")
		}
		label := strings.ToLower(strings.TrimSpace(row.Label))
		known := false
		for _, allowed := range firewallActionLabels {
			known = known || label == allowed
		}
		if !known {
			label = firewallOtherBucket
		}
		totals[label] += row.Value
	}
	buckets := make([]firewallActionBucket, 0, len(totals))
	for _, label := range append(append([]string{}, firewallActionLabels...), firewallOtherBucket) {
		if n, present := totals[label]; present {
			buckets = append(buckets, firewallActionBucket{Label: label, Count: n})
		}
	}
	return buckets, nil
}

// firewallLogStatsMetadata is the metadata-only projection of a stats read.
func firewallLogStatsMetadata(groupBy string, rows []opnsense.FirewallLogStat) (map[string]any, error) {
	out := map[string]any{"group_count": len(rows)}
	if groupBy != firewallActionGroup {
		return out, nil
	}
	buckets, err := firewallActionBuckets(rows)
	if err != nil {
		return nil, err
	}
	out["group_by"] = firewallActionGroup
	out["buckets"] = buckets
	return out, nil
}
