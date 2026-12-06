package cbom

import (
	"context"
	"fmt"
	"testing"

	"github.com/mirastacklabs-ai/mirasec/pkg/cyclonedx"
)

func TestCBOMEngine_ProcessScan(t *testing.T) {
	e := New(nil, nil, "")
	if e.Name() != "CBOMEngine" {
		t.Fatalf("unexpected name: %s", e.Name())
	}
	// A simple POST containing a BOM should return an id that includes bom hash computed by the canonicalizer.
	bom := []byte(`{"components":[{"name":"lib","purl":"pkg:generic/lib@1.0"}],"specVersion":"1.6"}`)
	id, err := e.ProcessScan(context.Background(), map[string]any{"bom": string(bom)})
	if err != nil {
		t.Fatalf("ProcessScan returned error: %v", err)
	}
	if id == "" {
		t.Fatalf("ProcessScan returned empty id")
	}
	// Compute expected bom hash via helper and verify id contains it.
	h, err := cyclonedx.ComputeBomHash(bom)
	if err != nil {
		t.Fatalf("ComputeBomHash failed: %v", err)
	}
	if id != fmt.Sprintf("cbom:%s", h) {
		t.Fatalf("expected id cbom:%s got %s", h, id)
	}
}
