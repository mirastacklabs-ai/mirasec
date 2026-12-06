package cbom

import (
	"testing"
)

func TestShouldClassifyAsCrypto_NoAssets(t *testing.T) {
	if shouldClassifyAsCrypto("sha256", nil) {
		t.Fatalf("expected no classification when cryptAssets is empty")
	}
	if shouldClassifyAsCrypto("rsa-2048", []map[string]any{}) {
		t.Fatalf("expected no classification when cryptAssets is empty (empty slice)")
	}
}

func TestShouldClassifyAsCrypto_WithAssets(t *testing.T) {
	dummy := []map[string]any{{"algorithm": "RSA"}}
	if !shouldClassifyAsCrypto("sha256", dummy) {
		t.Fatalf("expected classification when cryptAssets present for sha256")
	}
	if !shouldClassifyAsCrypto("rsa-2048", dummy) {
		t.Fatalf("expected classification when cryptAssets present for rsa-2048")
	}
	if !shouldClassifyAsCrypto("Ed25519", dummy) {
		t.Fatalf("expected classification to be case-insensitive and match Ed25519")
	}
}
