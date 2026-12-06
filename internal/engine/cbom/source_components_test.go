package cbom

import (
	"encoding/json"
	"strings"
	"testing"

	uuid "github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

func srcAsset(typ, name, lang, file string, line, offset int, snippet string) models.CryptoAsset {
	return models.CryptoAsset{
		ID: uuid.Must(uuid.NewV4()), AssetType: typ, Name: strings.ToUpper(name), Language: lang,
		Evidence: []models.Evidence{{File: file, LineStart: line, LineEnd: line, Offset: offset, Snippet: snippet}},
		Metadata: map[string]any{"detectedName": name},
	}
}

func occurrences(t *testing.T, comp map[string]any) []map[string]any {
	t.Helper()
	ev, _ := comp["evidence"].(map[string]any)
	occ, _ := ev["occurrences"].([]map[string]any)
	if occ == nil {
		t.Fatalf("component %v has no evidence.occurrences", comp["name"])
	}
	return occ
}

func TestSourceComponents_OneComponentPerAlgorithmWithOccurrences(t *testing.T) {
	scan := uuid.NewV5(uuid.NamespaceDNS, "sc")
	assets := []models.CryptoAsset{
		srcAsset("algorithm", "RSA", "scala", "b.scala", 2, 3, "KeyPairGenerator.getInstance(\"RSA\")"),
		srcAsset("algorithm", "EC", "java", "a.java", 5, 7, "x"),
		srcAsset("algorithm", "RSA", "java", "a.java", 4, 9, "y"),
	}
	comps := sourceComponents(scan, "", assets)
	if len(comps) != 2 {
		t.Fatalf("components = %d, want 2: %v", len(comps), comps)
	}
	if comps[0]["name"] != "EC" || comps[1]["name"] != "RSA" {
		t.Fatalf("components must be sorted by name: %v, %v", comps[0]["name"], comps[1]["name"])
	}
	rsa := comps[1]
	if rsa["type"] != "cryptographic-asset" {
		t.Fatalf("type = %v", rsa["type"])
	}
	if _, has := rsa["description"]; has {
		t.Fatal("component must not carry a description")
	}
	if rsa["cryptoProperties"] == nil {
		t.Fatal("algorithm component needs cryptoProperties")
	}
	occ := occurrences(t, rsa)
	if len(occ) != 2 {
		t.Fatalf("occurrences = %v", occ)
	}
	if occ[0]["location"] != "a.java" || occ[0]["line"] != 4 || occ[0]["offset"] != 9 || occ[0]["additionalContext"] != "y" {
		t.Fatalf("occ[0] = %v", occ[0])
	}
	if occ[1]["location"] != "b.scala" || occ[1]["line"] != 2 {
		t.Fatalf("occ[1] = %v", occ[1])
	}
	props, _ := rsa["properties"].([]map[string]any)
	if len(props) != 1 || props[0]["name"] != "mirasec:language" || props[0]["value"] != "java,scala" {
		t.Fatalf("properties = %v", rsa["properties"])
	}
	// deterministic bom-ref, independent of input order
	again := sourceComponents(scan, "", []models.CryptoAsset{assets[2], assets[1], assets[0]})
	if again[1]["bom-ref"] != rsa["bom-ref"] || rsa["bom-ref"] == "" {
		t.Fatalf("bom-ref not deterministic: %v vs %v", again[1]["bom-ref"], rsa["bom-ref"])
	}
	if b1, _ := json.Marshal(comps); string(b1) != mustJSON(t, again) {
		t.Fatalf("output depends on input order:\n%s\n%s", b1, mustJSON(t, again))
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestSourceComponents_LibraryAssetHasNoCryptoProperties(t *testing.T) {
	comps := sourceComponents(uuid.Nil, "", []models.CryptoAsset{
		srcAsset("library", "org.bouncycastle", "java", "A.java", 1, 8, "import org.bouncycastle.x.Y;"),
	})
	if len(comps) != 1 || comps[0]["type"] != "library" || comps[0]["name"] != "org.bouncycastle" {
		t.Fatalf("got %v", comps)
	}
	if comps[0]["cryptoProperties"] != nil {
		t.Fatal("library must not carry cryptoProperties")
	}
	if len(occurrences(t, comps[0])) != 1 {
		t.Fatal("library needs occurrences")
	}
}

func TestSourceComponents_NamesUseOriginalCaseOfFirstOccurrence(t *testing.T) {
	comps := sourceComponents(uuid.Nil, "", []models.CryptoAsset{
		srcAsset("algorithm", "SHA256withRSA", "java", "A.java", 3, 1, "s"),
		srcAsset("algorithm", "sha256withrsa", "java", "B.java", 3, 1, "s"),
	})
	if len(comps) != 1 || comps[0]["name"] != "SHA256withRSA" {
		t.Fatalf("got %v", comps)
	}
}

func TestSourceComponents_EmptyEvidenceFileSkipped(t *testing.T) {
	a := srcAsset("algorithm", "RSA", "java", "", 0, 0, "")
	comps := sourceComponents(uuid.Nil, "", []models.CryptoAsset{a})
	if len(comps) != 1 {
		t.Fatalf("got %v", comps)
	}
	if comps[0]["evidence"] != nil {
		t.Fatalf("no file, no occurrences: %v", comps[0]["evidence"])
	}
}

// Assets of different asset types with one name stay separate components with
// unique bom-refs.
func TestSourceComponents_SameNameDifferentAssetTypeKeepsBoth(t *testing.T) {
	comps := sourceComponents(uuid.Nil, "", []models.CryptoAsset{
		srcAsset("algorithm", "RSA", "java", "A.java", 1, 1, "a"),
		srcAsset("key", "RSA", "java", "B.java", 2, 1, "b"),
		srcAsset("library", "RSA", "java", "C.java", 3, 1, "c"),
	})
	if len(comps) != 3 {
		t.Fatalf("components = %d, want 3: %v", len(comps), comps)
	}
	refs := map[any]bool{}
	for _, c := range comps {
		refs[c["bom-ref"]] = true
	}
	if len(refs) != 3 {
		t.Fatalf("bom-refs not unique: %v", refs)
	}
}

func TestPersistFailureReasonPlural(t *testing.T) {
	if persistFailureReason(1) != "1 write failed to persist" || persistFailureReason(3) != "3 writes failed to persist" {
		t.Fatal(persistFailureReason(1), persistFailureReason(3))
	}
}
