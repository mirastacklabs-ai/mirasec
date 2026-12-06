package networkdiscovery

import (
	"context"
	"fmt"
)

var nmapSem chan struct{}

// InitGlobalNmapSemaphore initializes the package-level semaphore that
// throttles the number of concurrent nmap processes. Call once during
// startup with the configured limit (must be >0).
func InitGlobalNmapSemaphore(limit int) error {
	if limit <= 0 {
		return fmt.Errorf("limit must be > 0")
	}
	nmapSem = make(chan struct{}, limit)
	return nil
}

// AcquireNmap acquires a token from the global semaphore, blocking until
// available or context is cancelled. Returns an error if the context is done
// before a token is acquired.
func AcquireNmap(ctx context.Context) error {
	if nmapSem == nil {
		// uninitialized -> allow unlimited
		return nil
	}
	select {
	case nmapSem <- struct{}{}:
		// record metric
		NmapProcesses.Inc()
		NmapAcquires.Inc()
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// ReleaseNmap returns a previously acquired token back to the semaphore.
// If the semaphore is uninitialized this is a no-op.
func ReleaseNmap() {
	if nmapSem == nil {
		return
	}
	select {
	case <-nmapSem:
		// decrement metric when releasing
		NmapProcesses.Dec()
	default:
	}
}
