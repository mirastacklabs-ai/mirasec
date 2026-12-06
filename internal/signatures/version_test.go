package signatures_test

import (
	"context"
	"testing"
	"testing/fstest"

	"github.com/mirastacklabs-ai/mirasec/internal/signatures"
)

func seedVersion(t *testing.T, ver string) (string, func(string) string) {
	t.Helper()
	return ver, func(v string) string {
		return "signatureId: ver-pk\nlanguage: go\nversion: " + v + "\ntags: [public-key]\npatterns:\n  - signatureId: ver-pk\n    type: regex\n    value: 'rsa\\.GenerateKey'\n    name: RSA\n"
	}
}

func TestSeedSignatures_StoresVersion(t *testing.T) {
	ctx := context.Background()
	for in, want := range map[string]string{"0.1.2": "0.1.2", `"0.1.2"`: "0.1.2", "1.0": "1.0", "2": "2"} {
		st := newTestStore(t)
		_, rule := seedVersion(t, in)
		fsys := fstest.MapFS{"r/a.yaml": {Data: []byte(rule(in))}}
		if _, _, err := signatures.SeedSignatures(ctx, st, fsys, "r"); err != nil {
			t.Fatal(err)
		}
		sigs, _ := st.ListSignatures(ctx, "go", 10, 0)
		if len(sigs) != 1 || sigs[0].Version != want {
			t.Fatalf("version %q: got %+v, want %q", in, sigs, want)
		}
	}
}

func TestSeedSignatures_BackfillsVersionOfUnchangedRule(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	_, rule := seedVersion(t, "")
	fsys := fstest.MapFS{"r/a.yaml": {Data: []byte(rule("0.1.2"))}}
	if _, _, err := signatures.SeedSignatures(ctx, st, fsys, "r"); err != nil {
		t.Fatal(err)
	}
	sigs, _ := st.ListSignatures(ctx, "go", 10, 0)
	old := sigs[0]
	old.Version = "" // data dir seeded by an older mirasec
	if err := st.UpdateSignature(ctx, old); err != nil {
		t.Fatal(err)
	}
	if _, updated, err := signatures.SeedSignatures(ctx, st, fsys, "r"); err != nil || updated != 1 {
		t.Fatalf("updated=%d err=%v", updated, err)
	}
	sigs, _ = st.ListSignatures(ctx, "go", 10, 0)
	if sigs[0].Version != "0.1.2" {
		t.Fatalf("version = %q", sigs[0].Version)
	}
}
