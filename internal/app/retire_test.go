package app

import (
	"context"
	"io"
	"path/filepath"
	"testing"

	"github.com/mirastacklabs-ai/mirasec/internal/config"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
)

// A 0.1.0 data dir holds signatures that later versions removed; New drops them
// when the embedded rule set is in use.
func TestNew_RetiredSignaturesArePurged(t *testing.T) {
	dir := t.TempDir()
	st, err := store.NewStore(config.StorageConfig{Driver: "sqlite",
		SQLite: config.SQLiteConfig{Path: filepath.Join(dir, "mirasec.db"), WALMode: true}})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := st.EnsureSchema(ctx); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateSignature(ctx, oldGradleGAV()); err != nil {
		t.Fatal(err)
	}
	_ = st.(io.Closer).Close()

	a := newTestApp(t, dir)
	got, err := a.Store.GetSignature(ctx, "manifest-gradle-gav")
	if err != nil {
		t.Fatal(err)
	}
	if got != nil {
		t.Fatalf("retired signature still stored: %+v", got)
	}
}

// oldGradleGAV is manifest-gradle-gav as the embedded set shipped it before it was retired.
func oldGradleGAV() store.Signature {
	return store.Signature{
		ID: "manifest-gradle-gav", Language: "java", Tags: []string{"manifest", "gav"}, Priority: 7,
		Description:  "Detect Gradle/Maven GAV-like entries in manifests/build files",
		PatternsJSON: `[{"signatureId":"gradle-gav-1","type":"manifest","value":"group:"},{"signatureId":"pom-gav-1","type":"manifest","value":"<groupId>"}]`,
	}
}

// countingStore counts DeleteSignature calls.
type countingStore struct {
	store.Store
	deletes int
}

func (c *countingStore) DeleteSignature(ctx context.Context, id string) error {
	c.deletes++
	return c.Store.DeleteSignature(ctx, id)
}

func newRetireStore(t *testing.T) *countingStore {
	t.Helper()
	st, err := store.NewStore(config.StorageConfig{Driver: "sqlite",
		SQLite: config.SQLiteConfig{Path: filepath.Join(t.TempDir(), "mirasec.db"), WALMode: true}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.(io.Closer).Close() })
	if err := st.EnsureSchema(context.Background()); err != nil {
		t.Fatal(err)
	}
	return &countingStore{Store: st}
}

// The purge removes the old embedded signature once; a second start finds
// nothing to delete (the store has no metadata table, so "already ran" is
// "the old signature is gone").
func TestPurgeRetired_OnceOnly(t *testing.T) {
	ctx := context.Background()
	st := newRetireStore(t)
	if err := st.CreateSignature(ctx, oldGradleGAV()); err != nil {
		t.Fatal(err)
	}
	purgeRetiredSignatures(ctx, st)
	if st.deletes != 1 {
		t.Fatalf("first start: %d deletes, want 1", st.deletes)
	}
	purgeRetiredSignatures(ctx, st)
	if st.deletes != 1 {
		t.Fatalf("second start deleted again: %d deletes", st.deletes)
	}
}

// A signature that reuses the retired id with different content is the user's: keep it.
func TestPurgeRetired_KeepsUserSignature(t *testing.T) {
	ctx := context.Background()
	st := newRetireStore(t)
	mine := store.Signature{ID: "manifest-gradle-gav", Language: "java", Version: "2.0",
		Description: "my own rule", PatternsJSON: `[{"signatureId":"mine","type":"regex","value":"x"}]`}
	if err := st.CreateSignature(ctx, mine); err != nil {
		t.Fatal(err)
	}
	purgeRetiredSignatures(ctx, st)
	if st.deletes != 0 {
		t.Fatalf("user signature deleted (%d calls)", st.deletes)
	}
	got, err := st.GetSignature(ctx, "manifest-gradle-gav")
	if err != nil || got == nil {
		t.Fatalf("user signature gone: %v %v", got, err)
	}
}
