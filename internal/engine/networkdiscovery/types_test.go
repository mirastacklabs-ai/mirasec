package networkdiscovery

// Package networkdiscovery contains tests for the network discovery scanner engine.

import (
	"testing"
)

func TestNetworkDiscoveryTypes(t *testing.T) {
	// Basic type instantiation test
	_ = NetworkDiscoveryReport{}
	_ = DiscoveredEndpoint{}
	_ = OSInfo{}
	_ = PortInfo{}
	_ = ScanOptions{}
}
