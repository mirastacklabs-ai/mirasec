package models

// Scan status constants describe the lifecycle of a scan job.
const (
	ScanStatusPending   = "PENDING"
	ScanStatusRunning   = "RUNNING"
	ScanStatusCompleted = "COMPLETED"
	ScanStatusFailed    = "FAILED"
)

// ScanTypeNetworkDiscovery is the scan type identifier for network-discovery scans.
const ScanTypeNetworkDiscovery = "network-discovery"
