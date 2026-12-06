package cache

import (
	"context"
	"reflect"
	"testing"
	"time"
)

func TestMemory_SetGetEndpointScan(t *testing.T) {
	m := NewMemory(time.Minute, 10)
	in := EndpointScan{Endpoint: "a:443", Protocols: []string{"TLS1.3"}, CipherSuites: []string{"X"}, GeneratedAt: time.Unix(100, 0).UTC()}
	if err := m.SetEndpointScan(context.Background(), "a:443", in); err != nil {
		t.Fatal(err)
	}
	out, ok, err := m.GetEndpointScan(context.Background(), "a:443")
	if err != nil || !ok {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	if !reflect.DeepEqual(in, out) {
		t.Fatalf("got %+v want %+v", out, in)
	}
}

func TestMemory_Expiry(t *testing.T) {
	m := NewMemory(50*time.Millisecond, 10)
	_ = m.SetEndpointScan(context.Background(), "e", EndpointScan{Endpoint: "e"})
	time.Sleep(120 * time.Millisecond)
	if _, ok, _ := m.GetEndpointScan(context.Background(), "e"); ok {
		t.Fatal("expected expiry")
	}
}

func TestMemory_StageRelease(t *testing.T) {
	m := NewMemory(time.Minute, 10)
	ctx := context.Background()
	if err := m.Stage(ctx, "p", StagedCBOM{BomHash: "h"}); err != nil {
		t.Fatal(err)
	}
	if s, ok := m.getStaged("p"); !ok || s.BomHash != "h" {
		t.Fatalf("staged missing: %+v %v", s, ok)
	}
	if err := m.Release(ctx, "p"); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.getStaged("p"); ok {
		t.Fatal("expected released")
	}
}

func TestMemory_StageFileLanguages(t *testing.T) {
	m := NewMemory(time.Minute, 10)
	want := map[string]string{"a.go": "go", "b.py": "python"}
	if err := m.StageFileLanguages(context.Background(), "p", want); err != nil {
		t.Fatal(err)
	}
	got, ok := m.getFileLanguages("p")
	if !ok || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v ok=%v", got, ok)
	}
}

func TestMemory_MaxEntries(t *testing.T) {
	m := NewMemory(time.Minute, 2)
	ctx := context.Background()
	for _, k := range []string{"1", "2", "3"} {
		_ = m.SetEndpointScan(ctx, k, EndpointScan{Endpoint: k})
	}
	if _, ok, _ := m.GetEndpointScan(ctx, "1"); ok {
		t.Fatal("first key should be evicted")
	}
	if _, ok, _ := m.GetEndpointScan(ctx, "3"); !ok {
		t.Fatal("latest key missing")
	}
}
