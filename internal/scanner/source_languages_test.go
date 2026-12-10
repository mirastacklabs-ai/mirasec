package scanner

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/mirastacklabs-ai/mirasec/internal/store"
)

// A loaded pack's language is always scanned: no config file, a configured
// list that is shorter than the packs, and stray config.yaml files in the cwd
// or the scanned tree (which are untrusted and must be ignored).
func TestDetector_LoadedPackLanguagesAlwaysScanned(t *testing.T) {
	sig := store.Signature{ID: "sh", Language: "shell", PatternsJSON: `[{"type":"regex","value":"\\bOSSL_CALL\\(([A-Z]+)\\)"}]`}
	files := map[string]string{"a/x.sh": "OSSL_CALL(RSA)\n"}
	stray := "scanning:\n  source_code_languages:\n    - go\n"

	t.Run("no config", func(t *testing.T) {
		t.Chdir(t.TempDir())
		if n := len(detectDir(t, []store.Signature{sig}, 1, files)); n != 1 {
			t.Fatalf("detections = %d", n)
		}
	})
	t.Run("stray config.yaml in the cwd", func(t *testing.T) {
		cwd := t.TempDir()
		if err := os.WriteFile(filepath.Join(cwd, "config.yaml"), []byte(stray), 0o644); err != nil {
			t.Fatal(err)
		}
		t.Chdir(cwd)
		if n := len(detectDir(t, []store.Signature{sig}, 1, files)); n != 1 {
			t.Fatalf("detections = %d", n)
		}
	})
	t.Run("stray config.yaml in the scanned tree", func(t *testing.T) {
		t.Chdir(t.TempDir())
		f := map[string]string{"a/x.sh": "OSSL_CALL(RSA)\n", "config.yaml": stray}
		if n := len(detectDir(t, []store.Signature{sig}, 1, f)); n != 1 {
			t.Fatalf("detections = %d", n)
		}
	})
	t.Run("configured list with fewer languages", func(t *testing.T) {
		t.Chdir(t.TempDir())
		tmp := t.TempDir()
		if err := os.WriteFile(filepath.Join(tmp, "x.sh"), []byte("OSSL_CALL(RSA)\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		d := NewCodescanDetector(&fakeStoreForDetector{sigs: []store.Signature{sig}})
		d.ConfiguredLanguages = []string{"go"}
		dets, err := d.Detect(t.Context(), tmp)
		if err != nil || len(dets) != 1 {
			t.Fatalf("dets=%d err=%v", len(dets), err)
		}
	})
}

func TestMissingConfiguredLanguages(t *testing.T) {
	sigs := []store.Signature{{Language: "go"}, {Language: "shell"}, {Language: "shell"}, {Language: ""}, {Language: "Ruby"}}
	if got := missingConfiguredLanguages(sigs, nil); got != nil {
		t.Errorf("no configured list: %v", got)
	}
	got := missingConfiguredLanguages(sigs, []string{"go", ""})
	if !reflect.DeepEqual(got, []string{"ruby", "shell"}) {
		t.Errorf("missing = %v", got)
	}
}
