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
	if err := st.CreateSignature(ctx, store.Signature{ID: "manifest-gradle-gav", Language: "java", PatternsJSON: "[]"}); err != nil {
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
