package endpoint

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/gofrs/uuid/v5"
)

func TestRunEndpointScan_ResolvesMultipleIPs(t *testing.T) {
	oldLookup := lookupIP
	oldHook := scanTargetHook
	defer func() { lookupIP = oldLookup; scanTargetHook = oldHook }()

	lookupIP = func(host string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("1.1.1.1"), net.ParseIP("2.2.2.2")}, nil
	}

	var targets []string
	scanTargetHook = func(scanID uuid.UUID, target string) {
		targets = append(targets, target)
	}

	det := NewEndpointDetector(nil)
	det.timeout = 100 * time.Millisecond

	// We ignore the returned error; our assertion is that the hook was invoked for each IP
	_ = det.RunEndpointScan(context.Background(), uuid.NewV5(uuid.Nil, "test"), "example.com:443")

	if len(targets) != 2 {
		t.Fatalf("expected 2 targets to be scanned, got %d (targets=%v)", len(targets), targets)
	}
	// check target formatting
	t0 := targets[0]
	if t0 != "1.1.1.1:443" && t0 != "2.2.2.2:443" {
		t.Fatalf("unexpected target format: %s", t0)
	}
}
