package endpoint

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestRunTasks_Concurrency(t *testing.T) {
	ctx := context.Background()
	concurrency := 3
	var maxConcurrent int32
	var concurrent int32
	tasks := make([]Task, 0, 10)
	for i := 0; i < 10; i++ {
		tasks = append(tasks, func(ctx context.Context) (any, error) {
			atomic.AddInt32(&concurrent, 1)
			cur := atomic.LoadInt32(&concurrent)
			if cur > atomic.LoadInt32(&maxConcurrent) {
				atomic.StoreInt32(&maxConcurrent, cur)
			}
			// simulate work
			select {
			case <-ctx.Done():
				atomic.AddInt32(&concurrent, -1)
				return nil, ctx.Err()
			case <-time.After(50 * time.Millisecond):
				atomic.AddInt32(&concurrent, -1)
				return "ok", nil
			}
		})
	}
	res := RunTasks(ctx, concurrency, tasks)
	if len(res) != 10 {
		t.Fatalf("expected 10 results, got %d", len(res))
	}
	if atomic.LoadInt32(&maxConcurrent) > int32(concurrency) {
		t.Fatalf("expected max concurrent <= %d, got %d", concurrency, maxConcurrent)
	}
}

func TestRunTasks_Cancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	concurrency := 2
	tasks := make([]Task, 0, 5)
	for i := 0; i < 5; i++ {
		i := i
		tasks = append(tasks, func(ctx context.Context) (any, error) {
			if i == 2 {
				cancel()
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(100 * time.Millisecond):
				return "ok", nil
			}
		})
	}
	res := RunTasks(ctx, concurrency, tasks)
	// at least one should be canceled
	canceled := false
	for _, r := range res {
		if r.Err != nil {
			canceled = true
			break
		}
	}
	if !canceled {
		t.Fatalf("expected at least one canceled task")
	}
}
