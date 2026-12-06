package signatures

import (
	"context"
	"os"
	"testing"
)

// TestValidateOnDisk runs the loader against the on-disk signatures tree to
// surface any YAML parse or schema validation issues. This test is intended
// for local developer validation and will pass when the loader does not
// return a fatal error.
func TestValidateOnDisk(t *testing.T) {
	fs := &fakeStore{}
	// Use the repository path where signatures are checked in.
	_, _, err := SeedSignatures(context.Background(), fs, os.DirFS("../../signatures"), "codescan")
	if err != nil {
		t.Fatalf("SeedSignatures returned error: %v", err)
	}
}

// (no local fake store defined here; using fakeStore from loader_test.go)
