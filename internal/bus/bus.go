// Package bus is a small in-process publish/subscribe bus for scan progress events.
package bus

import (
	"context"
	"sync"
	"sync/atomic"

	"github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/logging"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

const defaultBuf = 256

// PersistFunc stores an event durably (for example store.AppendEvent).
type PersistFunc func(ctx context.Context, ev models.ProgressEvent) error

type subscriber struct {
	scanID uuid.UUID
	ch     chan models.ProgressEvent
}

// Bus fans events out to subscribers and persists every event.
type Bus struct {
	persist PersistFunc
	bufSize int
	dropped atomic.Uint64

	mu   sync.Mutex
	subs map[*subscriber]struct{}
}

// New creates a Bus. persist may be nil. bufSize <= 0 means 256.
func New(persist PersistFunc, bufSize int) *Bus {
	if bufSize <= 0 {
		bufSize = defaultBuf
	}
	return &Bus{persist: persist, bufSize: bufSize, subs: map[*subscriber]struct{}{}}
}

// Publish persists ev and delivers it to matching subscribers. It never blocks on
// subscribers: when a subscriber's buffer is full the oldest event is dropped.
// A persist error is logged, not returned.
func (b *Bus) Publish(ctx context.Context, ev models.ProgressEvent) {
	if b.persist != nil {
		if err := b.persist(ctx, ev); err != nil && logging.Logger != nil {
			logging.Logger.Warnw("bus: persist event failed", "error", err, "type", ev.Type, "scanId", ev.ScanID)
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for s := range b.subs {
		if s.scanID != uuid.Nil && s.scanID != ev.ScanID {
			continue
		}
		b.deliver(s, ev)
	}
}

// deliver sends ev, dropping the oldest buffered event when full. Caller holds b.mu,
// which also guards against a concurrent close of s.ch.
func (b *Bus) deliver(s *subscriber, ev models.ProgressEvent) {
	for {
		select {
		case s.ch <- ev:
			return
		default:
		}
		select {
		case <-s.ch:
			b.dropped.Add(1)
		default:
		}
	}
}

// Subscribe returns a channel of events for scanID (uuid.Nil means all scans).
// The channel is closed when ctx ends.
func (b *Bus) Subscribe(ctx context.Context, scanID uuid.UUID) <-chan models.ProgressEvent {
	s := &subscriber{scanID: scanID, ch: make(chan models.ProgressEvent, b.bufSize)}
	b.mu.Lock()
	b.subs[s] = struct{}{}
	b.mu.Unlock()
	go func() {
		<-ctx.Done()
		b.mu.Lock()
		delete(b.subs, s)
		close(s.ch)
		b.mu.Unlock()
	}()
	return s.ch
}

// Dropped returns how many events were discarded because a subscriber was slow.
func (b *Bus) Dropped() uint64 { return b.dropped.Load() }
