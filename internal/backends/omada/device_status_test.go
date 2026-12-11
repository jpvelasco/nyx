package omada

import "testing"

func TestNormalizeDeviceStatus(t *testing.T) {
	tests := []struct {
		name       string
		statusCode int
		want       DeviceStatus
	}{
		// Connected states
		{"connected", 14, DeviceStatusConnected},
		{"connected_wireless", 15, DeviceStatusConnected},
		{"connected_migrating", 16, DeviceStatusConnected},
		{"connected_wireless_migrating", 17, DeviceStatusConnected},

		// Disconnected states
		{"disconnected", 0, DeviceStatusDisconnected},
		{"disconnected_migrating", 1, DeviceStatusDisconnected},

		// Pending states
		{"pending", 20, DeviceStatusPending},
		{"pending_wireless", 21, DeviceStatusPending},

		// Transitional states
		{"provisioning", 10, DeviceStatusProvisioning},
		{"configuring", 11, DeviceStatusConfiguring},
		{"upgrading", 12, DeviceStatusUpgrading},
		{"rebooting", 13, DeviceStatusRebooting},

		// Heartbeat missed states
		{"heartbeat_missed", 30, DeviceStatusHeartbeatMissed},
		{"heartbeat_missed_wireless", 31, DeviceStatusHeartbeatMissed},
		{"heartbeat_missed_migrating", 32, DeviceStatusHeartbeatMissed},
		{"heartbeat_missed_wireless_migrating", 33, DeviceStatusHeartbeatMissed},

		// Isolated states
		{"isolated", 40, DeviceStatusIsolated},
		{"isolated_migrating", 41, DeviceStatusIsolated},

		// Adoption states
		{"adopting", 22, DeviceStatusAdopting},
		{"adopting_wireless", 23, DeviceStatusAdopting},
		{"adopt_failed", 24, DeviceStatusAdoptFailed},
		{"adopt_failed_wireless", 25, DeviceStatusAdoptFailed},

		// Managed externally
		{"managed_externally", 26, DeviceStatusManagedExternally},
		{"managed_externally_wireless", 27, DeviceStatusManagedExternally},

		// Unknown codes
		{"unknown_code_999", 999, DeviceStatusUnknown},
		{"negative_one", -1, DeviceStatusUnknown},
		{"zero_is_disconnected_not_unknown", 0, DeviceStatusDisconnected},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := NormalizeDeviceStatus(tt.statusCode)
			if got != tt.want {
				t.Errorf("NormalizeDeviceStatus(%d) = %q, want %q", tt.statusCode, got, tt.want)
			}
		})
	}
}

func TestDeviceStatusConstants(t *testing.T) {
	// Verify all constants are distinct and non-empty.
	statuses := []DeviceStatus{
		DeviceStatusUnknown,
		DeviceStatusConnected,
		DeviceStatusDisconnected,
		DeviceStatusPending,
		DeviceStatusProvisioning,
		DeviceStatusConfiguring,
		DeviceStatusUpgrading,
		DeviceStatusRebooting,
		DeviceStatusHeartbeatMissed,
		DeviceStatusIsolated,
		DeviceStatusAdopting,
		DeviceStatusAdoptFailed,
		DeviceStatusManagedExternally,
	}

	seen := make(map[DeviceStatus]bool)
	for _, s := range statuses {
		if s == "" {
			t.Error("status constant is empty")
		}
		if seen[s] {
			t.Errorf("duplicate status constant: %q", s)
		}
		seen[s] = true
	}
}
