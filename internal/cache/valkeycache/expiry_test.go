package valkeycache

import (
	"context"
	"testing"
	"time"
)

func TestSetEndpointScan_Expires(t *testing.T) {
	fc := newFakeCmdable()
	c := &Cache{client: fc, ttl: 10 * time.Millisecond}
	payload := EndpointScan{Endpoint: "example.com:443"}
	if err := c.SetEndpointScan(context.Background(), "example.com:443", payload); err != nil {
		t.Fatalf("SetEndpointScan error: %v", err)
	}
	// Immediately present
	if _, ok, _ := c.GetEndpointScan(context.Background(), "example.com:443"); !ok {
		t.Fatalf("expected cache hit immediately after set")
	}
	// Wait for expiry
	time.Sleep(25 * time.Millisecond)
	if _, ok, _ := c.GetEndpointScan(context.Background(), "example.com:443"); ok {
		t.Fatalf("expected cache miss after TTL expiry")
	}
}
