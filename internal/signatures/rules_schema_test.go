package signatures_test

import (
	"encoding/json"
	"testing"

	sigfs "github.com/mirastacklabs-ai/mirasec/signatures"
	"github.com/xeipuuv/gojsonschema"
)

func validateRule(t *testing.T, doc map[string]any) bool {
	t.Helper()
	sb, err := sigfs.FS.ReadFile("codescan/rules.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	schema, err := gojsonschema.NewSchema(gojsonschema.NewBytesLoader(sb))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(doc)
	res, err := schema.Validate(gojsonschema.NewBytesLoader(b))
	if err != nil {
		t.Fatal(err)
	}
	return res.Valid()
}

func ruleWith(pattern map[string]any) map[string]any {
	p := map[string]any{"signatureId": "p1", "type": "regex", "value": "x"}
	for k, v := range pattern {
		p[k] = v
	}
	return map[string]any{"signatureId": "r", "language": "java", "patterns": []any{p}}
}

func TestRulesSchema_PatternNameAndAssetType(t *testing.T) {
	if !validateRule(t, ruleWith(map[string]any{"name": "SecureRandom", "assetType": "algorithm"})) {
		t.Fatal("name + assetType must validate")
	}
	for _, at := range []string{"algorithm", "library", "protocol", "key", "certificate"} {
		if !validateRule(t, ruleWith(map[string]any{"assetType": at})) {
			t.Fatalf("assetType %q must validate", at)
		}
	}
	if validateRule(t, ruleWith(map[string]any{"assetType": "bogus"})) {
		t.Fatal("unknown assetType must be rejected")
	}
	if validateRule(t, ruleWith(map[string]any{"name": 5})) {
		t.Fatal("non-string name must be rejected")
	}
	if validateRule(t, ruleWith(map[string]any{"unknownKey": 1})) {
		t.Fatal("unknown pattern keys must still be rejected")
	}
}

func TestRulesSchema_V012Fields(t *testing.T) {
	for _, u := range []string{"signature", "key_exchange", "encryption", "hash", "mac", "rng", "kdf"} {
		if !validateRule(t, ruleWith(map[string]any{"usage": u})) {
			t.Fatalf("usage %q must validate", u)
		}
	}
	if validateRule(t, ruleWith(map[string]any{"usage": "bogus"})) {
		t.Fatal("unknown usage must be rejected")
	}
	if !validateRule(t, ruleWith(map[string]any{"heuristic": true, "confidence": 0.6})) {
		t.Fatal("heuristic must validate")
	}
	if validateRule(t, ruleWith(map[string]any{"heuristic": "yes"})) {
		t.Fatal("non-bool heuristic must be rejected")
	}
	for _, r := range []string{"tls-context", "tls-groups"} {
		if !validateRule(t, ruleWith(map[string]any{"role": r})) {
			t.Fatalf("role %q must validate", r)
		}
	}
	if validateRule(t, ruleWith(map[string]any{"role": "other"})) {
		t.Fatal("unknown role must be rejected")
	}
	r := ruleWith(nil)
	r["prefilter"] = []any{"SSL_", "EVP_"}
	if !validateRule(t, r) {
		t.Fatal("prefilter must validate")
	}
	r["prefilter"] = []any{1}
	if validateRule(t, r) {
		t.Fatal("non-string prefilter items must be rejected")
	}
	r["prefilter"] = "SSL_"
	if validateRule(t, r) {
		t.Fatal("non-array prefilter must be rejected")
	}
}

func TestRulesSchema_HeuristicConfidenceCap(t *testing.T) {
	if validateRule(t, ruleWith(map[string]any{"heuristic": true, "confidence": 0.7})) {
		t.Fatal("heuristic with confidence > 0.6 must be rejected")
	}
	if !validateRule(t, ruleWith(map[string]any{"heuristic": false, "confidence": 0.9})) {
		t.Fatal("non-heuristic confidence 0.9 must validate")
	}
}
