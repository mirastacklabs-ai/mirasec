package endpoint

import (
	"context"
	"fmt"
	"runtime/debug"
	"sync"

	"github.com/mirastacklabs-ai/mirasec/internal/logging"
)

// Task is a unit of work run by the worker pool. It returns a result and an error.
type Task func(ctx context.Context) (any, error)

// TaskResult holds task outcome
type TaskResult struct {
	Value any
	Err   error
}

// RunTasks executes tasks with bounded concurrency, honoring context cancellation.
// It returns a slice of TaskResult in the same order as tasks were provided.
func RunTasks(ctx context.Context, concurrency int, tasks []Task) []TaskResult {
	if concurrency <= 0 {
		concurrency = 4
	}
	results := make([]TaskResult, len(tasks))
	var wg sync.WaitGroup
	sem := make(chan struct{}, concurrency)
	for i, task := range tasks {
		select {
		case <-ctx.Done():
			results[i] = TaskResult{nil, ctx.Err()}
			continue
		default:
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(idx int, t Task) {
			defer wg.Done()
			defer func() { <-sem }()
			defer func() {
				if r := recover(); r != nil {
					logging.Logger.Errorw("endpoint task panicked", "panic", fmt.Sprint(r), "stack", string(debug.Stack()))
					results[idx] = TaskResult{nil, fmt.Errorf("internal error: %v", r)}
				}
			}()
			val, err := t(ctx)
			results[idx] = TaskResult{val, err}
		}(i, task)
	}
	wg.Wait()
	return results
}
