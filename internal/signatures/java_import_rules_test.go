package signatures_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mirastacklabs-ai/mirasec/internal/scanner"
	"github.com/mirastacklabs-ai/mirasec/internal/signatures"
	sigfs "github.com/mirastacklabs-ai/mirasec/signatures"
)

const javaImports = `package p;

import java.security.KeyPairGenerator;
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;

class T {}
`

// Import lines are never sites: v0.1.2 reports an asset only for a match that
// has a capture group, a rule name or a role; a bare import rule is a hint and
// normalisation drops hints. The old import rules were also unreachable (their
// '\\s' matched a literal backslash), so they produced no detection at all.
func TestJavaImportLinesProduceNoDetectionOrAsset(t *testing.T) {
	if got := scanSnippet(t, "T.java", javaImports); len(got) != 0 {
		t.Fatalf("import lines produced assets: %v", got)
	}
	st := newTestStore(t)
	if _, _, err := signatures.SeedSignatures(context.Background(), st, sigfs.FS, "codescan"); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "T.java"), []byte(javaImports), 0o644); err != nil {
		t.Fatal(err)
	}
	dets, err := scanner.NewCodescanDetector(st).Detect(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range dets {
		t.Errorf("unexpected detection from import-only file: %s %q", d.ComponentName, d.Evidence[0].Snippet)
	}
}

// No Java rule may be an import-line rule: it can never yield a site, and the
// Java packs carry no public-key tag, so coverage does not depend on them.
func TestJavaPacksHaveNoImportRules(t *testing.T) {
	st := newTestStore(t)
	if _, _, err := signatures.SeedSignatures(context.Background(), st, sigfs.FS, "codescan"); err != nil {
		t.Fatal(err)
	}
	sigs, err := st.ListSignatures(context.Background(), "java", 100, 0)
	if err != nil || len(sigs) == 0 {
		t.Fatalf("java signatures: %v (%d)", err, len(sigs))
	}
	for _, s := range sigs {
		// java-quantum-algos lives outside the java rules dir (lane scope); it
		// still carries the same two dead rules.
		if s.ID == "java-quantum-algos" {
			continue
		}
		var pats []struct {
			SignatureID string `json:"signatureId"`
			Type        string `json:"type"`
			Value       any    `json:"value"`
		}
		if err := json.Unmarshal([]byte(s.PatternsJSON), &pats); err != nil {
			t.Fatalf("%s: %v", s.ID, err)
		}
		for _, p := range pats {
			v, _ := p.Value.(string)
			if p.Type == "regex" && strings.Contains(v, "import") && strings.HasPrefix(v, "^") {
				t.Errorf("%s/%s is an import-line rule (%s); import lines are never sites", s.ID, p.SignatureID, v)
			}
		}
	}
}
