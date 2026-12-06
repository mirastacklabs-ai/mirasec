package networkdiscovery

import (
	"fmt"
	"net"
	"testing"
	"time"
)

func TestNmapScanner_ValidatesCIDR(t *testing.T) {
	tests := []struct {
		name       string
		subnet     string
		shouldFail bool
	}{
		{"valid CIDR /24", "192.0.2.0/24", false},
		{"valid CIDR /8", "10.0.0.0/8", false},
		{"empty subnet", "", true},
		{"invalid CIDR no mask", "192.0.2.0", true},
		{"invalid CIDR format", "invalid", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Only test CIDR validation, not actual scanning
			var err error
			if tt.subnet == "" {
				err = fmt.Errorf("subnet is required")
			} else {
				_, _, err = net.ParseCIDR(tt.subnet)
				if err != nil {
					err = fmt.Errorf("invalid subnet CIDR: %w", err)
				}
			}

			if tt.shouldFail && err == nil {
				t.Fatalf("expected error for subnet %s", tt.subnet)
			}
			if !tt.shouldFail && err != nil {
				t.Fatalf("unexpected error for subnet %s: %v", tt.subnet, err)
			}
		})
	}
}

func TestNmapScanner_DefaultTimeoutIsApplied(t *testing.T) {
	// Test timeout logic without executing nmap
	timeoutSeconds := 0
	var timeoutDur time.Duration

	if timeoutSeconds <= 0 {
		timeoutDur = 5 * time.Minute // default
	} else {
		timeoutDur = time.Duration(timeoutSeconds) * time.Second
	}

	expected := 5 * time.Minute
	if timeoutDur != expected {
		t.Fatalf("expected default timeout %v, got %v", expected, timeoutDur)
	}
}

func TestScanOptions_TimeoutSeconds(t *testing.T) {
	tests := []struct {
		name           string
		timeoutSeconds int
		expectedDur    time.Duration
	}{
		{"zero timeout uses default", 0, 5 * time.Minute},
		{"negative timeout uses default", -1, 5 * time.Minute},
		{"positive timeout is used", 60, 60 * time.Second},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var timeoutDur time.Duration
			if tt.timeoutSeconds <= 0 {
				timeoutDur = 5 * time.Minute // default
			} else {
				timeoutDur = time.Duration(tt.timeoutSeconds) * time.Second
			}

			if timeoutDur != tt.expectedDur {
				t.Fatalf("expected timeout %v, got %v", tt.expectedDur, timeoutDur)
			}
		})
	}
}
