package networkdiscovery

import (
	"context"
	"time"

	"github.com/gofrs/uuid/v5"
)

// NetworkDiscoveryReport represents a completed network scan report.
type NetworkDiscoveryReport struct {
	ScanID      uuid.UUID
	ReportID    uuid.UUID
	Network     string
	Netmask     string
	Ports       string
	SubmittedAt time.Time
	Results     []DiscoveredEndpoint
}

// DiscoveredEndpoint represents a discovered host and its details.
type DiscoveredEndpoint struct {
	IP    string
	OS    *OSInfo
	Ports []PortInfo
}

// OSInfo contains detected OS name and confidence.
type OSInfo struct {
	Name       string
	Confidence int
}

// PortInfo contains details about a discovered port.
type PortInfo struct {
	Port              int
	Protocol          string
	Service           string
	ServiceConfidence int
	IsTLS             bool
	TLSVersion        string
	// Status indicates the result for a port (e.g., "open", "closed", "timeout").
	Status string
}

// ScanOptions configures a network scan.
type ScanOptions struct {
	TimeoutSeconds   int
	Ports            string
	ServiceDetection bool
	TLSDetection     bool
	OSDetection      bool
	// PortIdleTimeoutSeconds sets the per-host/port idle timeout in seconds.
	// This is used to pass a host-timeout to nmap so slow hosts don't stall
	// the entire scan. Default recommended value is 10 seconds.
	PortIdleTimeoutSeconds int
}

// Scanner defines the interface for running a network discovery scan.
type Scanner interface {
	// Scan executes a network discovery scan for the given subnet and options.
	// The publisher callback may be provided to stream incremental progress events
	// (per-host updates) back to the caller; the scanner should call the
	// publisher with models.ProgressEvent when available. Publisher may be nil.
	Scan(ctx context.Context, subnet string, opts ScanOptions, publisher func(any) error) (*NetworkDiscoveryReport, error)
}
