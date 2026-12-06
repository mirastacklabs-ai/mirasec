package signatures_test

import (
	"context"
	"fmt"
	"testing"
	"testing/fstest"

	"github.com/mirastacklabs-ai/mirasec/internal/signatures"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
)

func seedVersion(t *testing.T, ver string) (string, func(string) string) {
	t.Helper()
	return ver, func(v string) string {
		return "signatureId: ver-pk\nlanguage: go\nversion: " + v + "\ntags: [public-key]\npatterns:\n  - signatureId: ver-pk\n    type: regex\n    value: 'rsa\\.GenerateKey'\n    name: RSA\n"
	}
}

func TestSeedSignatures_StoresVersion(t *testing.T) {
	ctx := context.Background()
	for in, want := range map[string]string{"0.1.2": "0.1.2", `"0.1.2"`: "0.1.2", "1.0": "1.0", "2": "2", "1.10": "1.10"} {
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

func TestSeedSignatures_LoadsMoreThanOnePageOfSignatures(t *testing.T) {
	// the detector pages signatures 500 at a time; both edges must load fully
	for _, n := range []int{500, 501} {
		ctx := context.Background()
		st := newTestStore(t)
		fsys := fstest.MapFS{}
		for i := 0; i < n; i++ {
			id := fmt.Sprintf("bulk-%04d", i)
			fsys["r/"+id+".yaml"] = &fstest.MapFile{Data: []byte("signatureId: " + id + "\nlanguage: go\nversion: 0.1.2\ntags: [public-key]\npatterns:\n  - signatureId: " + id + "\n    type: regex\n    value: 'x'\n    name: RSA\n")}
		}
		if _, _, err := signatures.SeedSignatures(ctx, st, fsys, "r"); err != nil {
			t.Fatal(err)
		}
		var all []store.Signature
		for off := 0; ; off += 500 {
			page, err := st.ListSignatures(ctx, "", 500, off)
			if err != nil {
				t.Fatal(err)
			}
			all = append(all, page...)
			if len(page) < 500 {
				break
			}
		}
		if len(all) != n {
			t.Fatalf("%d signatures: paged %d", n, len(all))
		}
	}
}
