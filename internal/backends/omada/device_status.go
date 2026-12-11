package omada

// DeviceStatus represents the normalized operational state of a device.
type DeviceStatus string

const (
	DeviceStatusUnknown           DeviceStatus = "unknown"
	DeviceStatusConnected         DeviceStatus = "connected"
	DeviceStatusDisconnected      DeviceStatus = "disconnected"
	DeviceStatusPending           DeviceStatus = "pending"
	DeviceStatusProvisioning      DeviceStatus = "provisioning"
	DeviceStatusConfiguring       DeviceStatus = "configuring"
	DeviceStatusUpgrading         DeviceStatus = "upgrading"
	DeviceStatusRebooting         DeviceStatus = "rebooting"
	DeviceStatusHeartbeatMissed   DeviceStatus = "heartbeat_missed"
	DeviceStatusIsolated          DeviceStatus = "isolated"
	DeviceStatusAdopting          DeviceStatus = "adopting"
	DeviceStatusAdoptFailed       DeviceStatus = "adopt_failed"
	DeviceStatusManagedExternally DeviceStatus = "managed_externally"
)

// NormalizeDeviceStatus maps the granular status code to a normalized string.
// Unknown codes map to "unknown" rather than guessing connected/disconnected.
func NormalizeDeviceStatus(statusCode int) DeviceStatus {
	switch statusCode {
	case 14, 15, 16, 17: // CONNECTED, CONNECTED_WIRELESS, CONNECTED_MIGRATING, CONNECTED_WIRELESS_MIGRATING
		return DeviceStatusConnected
	case 0, 1: // DISCONNECTED, DISCONNECTED_MIGRATING
		return DeviceStatusDisconnected
	case 20, 21: // PENDING, PENDING_WIRELESS
		return DeviceStatusPending
	case 10: // PROVISIONING
		return DeviceStatusProvisioning
	case 11: // CONFIGURING
		return DeviceStatusConfiguring
	case 12: // UPGRADING
		return DeviceStatusUpgrading
	case 13: // REBOOTING
		return DeviceStatusRebooting
	case 30, 31, 32, 33: // HEARTBEAT_MISSED variants
		return DeviceStatusHeartbeatMissed
	case 40, 41: // ISOLATED, ISOLATED_MIGRATING
		return DeviceStatusIsolated
	case 22, 23: // ADOPTING, ADOPTING_WIRELESS
		return DeviceStatusAdopting
	case 24, 25: // ADOPT_FAILED, ADOPT_FAILED_WIRELESS
		return DeviceStatusAdoptFailed
	case 26, 27: // MANAGED_EXTERNALLY, MANAGED_EXTERNALLY_WIRELESS
		return DeviceStatusManagedExternally
	default:
		return DeviceStatusUnknown
	}
}
