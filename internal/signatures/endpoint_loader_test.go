package signatures

import (
	"context"
	"os"
	"testing"
)

// Test validating endpointscan signatures on disk using the SeedSignatures loader.
func TestSeedEndpointSignatures(t *testing.T) {
	fs := &fakeStore{}
	created, updated, err := SeedSignatures(context.Background(), fs, os.DirFS("../../signatures"), "endpointscan")
	if err != nil {
		t.Fatalf("SeedSignatures returned error: %v", err)
	}
	if created == 0 && updated == 0 {
		t.Fatalf("expected at least one signature to be created or updated in endpointscan; got created=%d updated=%d", created, updated)
	}
}
