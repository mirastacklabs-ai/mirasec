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
