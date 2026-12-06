package networkdiscovery

import (
	"context"
	"testing"
	"time"
)

func TestSemaphore_AcquireRelease(t *testing.T) {
	// initialize small semaphore
	if err := InitGlobalNmapSemaphore(1); err != nil {
		t.Fatalf("init: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := AcquireNmap(ctx); err != nil {
		t.Fatalf("acquire first: %v", err)
	}

	// second acquire should block and then hit context deadline
	ctx2, cancel2 := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel2()
	if err := AcquireNmap(ctx2); err == nil {
		t.Fatalf("expected second acquire to fail due to timeout")
	}

	// release and then acquire should succeed
	ReleaseNmap()
	ctx3, cancel3 := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel3()
	if err := AcquireNmap(ctx3); err != nil {
		t.Fatalf("acquire after release: %v", err)
	}
	ReleaseNmap()
}
