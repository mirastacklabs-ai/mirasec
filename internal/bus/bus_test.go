package bus

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

func ev(scan uuid.UUID, seq int) models.ProgressEvent {
	return models.ProgressEvent{ID: uuid.Must(uuid.NewV4()), ScanID: scan, Type: "scan.progress", Payload: map[string]any{"seq": seq}}
}

func recv(t *testing.T, ch <-chan models.ProgressEvent) models.ProgressEvent {
	t.Helper()
	select {
	case e, ok := <-ch:
		if !ok {
			t.Fatal("channel closed")
		}
		return e
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for event")
	}
	return models.ProgressEvent{}
}

func TestBus_DeliversToScanSubscriber(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a, b := uuid.Must(uuid.NewV4()), uuid.Must(uuid.NewV4())
	bs := New(nil, 8)
	ch := bs.Subscribe(ctx, a)
	bs.Publish(ctx, ev(b, 1))
	bs.Publish(ctx, ev(a, 2))
	if got := recv(t, ch); got.ScanID != a || got.Payload["seq"] != 2 {
		t.Fatalf("unexpected event %+v", got)
	}
	select {
	case e := <-ch:
		t.Fatalf("unexpected extra event %+v", e)
	default:
	}
}

func TestBus_WildcardReceivesAll(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a, b := uuid.Must(uuid.NewV4()), uuid.Must(uuid.NewV4())
	bs := New(nil, 8)
	ch := bs.Subscribe(ctx, uuid.Nil)
	bs.Publish(ctx, ev(a, 1))
	bs.Publish(ctx, ev(b, 2))
	if recv(t, ch).ScanID != a || recv(t, ch).ScanID != b {
		t.Fatal("wildcard missed an event")
	}
}

func TestBus_PublishNeverBlocks_DropsOldest(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	bs := New(nil, 2)
	ch := bs.Subscribe(ctx, uuid.Nil)
	start := time.Now()
	for i := 1; i <= 5; i++ {
		bs.Publish(ctx, ev(uuid.Nil, i))
	}
	if time.Since(start) > 100*time.Millisecond {
		t.Fatal("publish blocked")
	}
	if got := recv(t, ch).Payload["seq"]; got != 4 {
		t.Fatalf("first seq %v want 4", got)
	}
	if got := recv(t, ch).Payload["seq"]; got != 5 {
		t.Fatalf("second seq %v want 5", got)
	}
	if bs.Dropped() != 3 {
		t.Fatalf("dropped=%d want 3", bs.Dropped())
	}
}

func TestBus_ClosesOnContextCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	ch := New(nil, 1).Subscribe(ctx, uuid.Nil)
	cancel()
	select {
	case _, ok := <-ch:
		if ok {
			t.Fatal("expected closed channel")
		}
	case <-time.After(time.Second):
		t.Fatal("channel not closed")
	}
}

func TestBus_PersistsEveryEvent(t *testing.T) {
	var got []int
	bs := New(func(_ context.Context, e models.ProgressEvent) error {
		got = append(got, e.Payload["seq"].(int))
		return nil
	}, 0)
	for i := 1; i <= 3; i++ {
		bs.Publish(context.Background(), ev(uuid.Nil, i))
	}
	if len(got) != 3 || got[0] != 1 || got[1] != 2 || got[2] != 3 {
		t.Fatalf("persisted %v", got)
	}
}

func TestBus_ConcurrentPublishSubscribe(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	bs := New(nil, 16)
	var subs sync.WaitGroup
	for i := 0; i < 5; i++ {
		ch := bs.Subscribe(ctx, uuid.Nil)
		subs.Add(1)
		go func() {
			defer subs.Done()
			for range ch {
			}
		}()
	}
	var pubs sync.WaitGroup
	for g := 0; g < 10; g++ {
		pubs.Add(1)
		go func() {
			defer pubs.Done()
			for i := 0; i < 100; i++ {
				bs.Publish(ctx, ev(uuid.Nil, i))
			}
		}()
	}
	pubs.Wait()
	cancel()
	subs.Wait()
}
