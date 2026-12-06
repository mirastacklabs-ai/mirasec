package networkdiscovery

import (
	"net"
	"testing"
)

func TestSplitCIDR_ProducesExpectedCount(t *testing.T) {
	_, ipNet, _ := net.ParseCIDR("10.0.0.0/16")
	chunks, err := SplitCIDR(ipNet, 24)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(chunks) != 256 {
		t.Fatalf("expected 256 /24 chunks for /16 -> /24, got %d", len(chunks))
	}
}

func TestSplitCIDR_ChunkPrefixLessThanBaseUsesBase(t *testing.T) {
	_, ipNet, _ := net.ParseCIDR("10.0.0.0/24")
	chunks, err := SplitCIDR(ipNet, 16)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// chunkPrefix was smaller than base prefix; should return single chunk
	if len(chunks) != 1 {
		t.Fatalf("expected 1 chunk when chunkPrefix < base prefix, got %d", len(chunks))
	}
}
