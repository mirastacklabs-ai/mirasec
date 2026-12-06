package signatures_test

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/mirastacklabs-ai/mirasec/internal/config"
	"github.com/mirastacklabs-ai/mirasec/internal/signatures"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
	sigfs "github.com/mirastacklabs-ai/mirasec/signatures"
)

func newTestStore(t *testing.T) store.Store {
	t.Helper()
	st, err := store.NewStore(config.StorageConfig{
		Driver: "sqlite",
		SQLite: config.SQLiteConfig{Path: filepath.Join(t.TempDir(), "t.db"), WALMode: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.(io.Closer).Close() }) // Windows cannot delete an open db file
	if err := st.EnsureSchema(context.Background()); err != nil {
		t.Fatal(err)
	}
	return st
}

func TestSeedSignatures_FromEmbeddedFS(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	for _, dir := range []string{"codescan", "endpointscan"} {
		created, _, err := signatures.SeedSignatures(ctx, st, sigfs.FS, dir)
		if err != nil {
			t.Fatalf("%s: %v", dir, err)
		}
		if created == 0 {
			t.Fatalf("%s: expected created > 0", dir)
		}
	}
	sigs, err := st.ListSignatures(ctx, "go", 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, s := range sigs {
		if s.ID == "go-crypto-imports" || s.Metadata["signatureId"] == "go-crypto-imports" {
			found = true
		}
	}
	if !found {
		t.Fatalf("go-crypto-imports not found among %d go signatures", len(sigs))
	}
}

func TestSeedSignatures_DirOverride(t *testing.T) {
	dir := t.TempDir()
	rule := `signatureId: my-rule
language: go
patterns:
  - signatureId: p1
    type: regex
    value: "foo"
`
	if err := os.WriteFile(filepath.Join(dir, "r.yaml"), []byte(rule), 0o600); err != nil {
		t.Fatal(err)
	}
	created, _, err := signatures.SeedSignatures(context.Background(), newTestStore(t), os.DirFS(dir), ".")
	if err != nil {
		t.Fatal(err)
	}
	if created != 1 {
		t.Fatalf("created=%d want 1", created)
	}
}
