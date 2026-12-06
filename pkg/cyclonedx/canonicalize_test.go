package cyclonedx

import (
	"testing"
)

func TestCanonicalizeJSONAndHash(t *testing.T) {
	// same data but with different key order and spacing
	a := []byte(`{"components":[{"name":"lib","purl":"pkg:generic/lib@1.0"}],"specVersion":"1.6"}`)
	b := []byte(`{
		"specVersion": "1.6",
        "components": [ { "purl": "pkg:generic/lib@1.0", "name": "lib" } ]
    }`)

	ca, err := CanonicalizeJSON(a)
	if err != nil {
		t.Fatalf("Canonicalize a failed: %v", err)
	}
	cb, err := CanonicalizeJSON(b)
	if err != nil {
		t.Fatalf("Canonicalize b failed: %v", err)
	}
	if string(ca) != string(cb) {
		t.Fatalf("Canonicalized outputs differ:\nA:%s\nB:%s", string(ca), string(cb))
	}

	ha, err := ComputeBomHash(a)
	if err != nil {
		t.Fatalf("ComputeBomHash a failed: %v", err)
	}
	hb, err := ComputeBomHash(b)
	if err != nil {
		t.Fatalf("ComputeBomHash b failed: %v", err)
	}
	if ha != hb {
		t.Fatalf("Hashes differ: %s != %s", ha, hb)
	}
}
