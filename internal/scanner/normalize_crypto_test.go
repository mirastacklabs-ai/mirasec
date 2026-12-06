package scanner

import (
	"testing"

	"github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

func TestNormalizeDetectionsToCrypto_DefaultAgilityEmpty(t *testing.T) {
	// Create a minimal detection without metadata
	det := models.Detection{
		ID:            uuid.Must(uuid.NewV4()),
		Language:      "go",
		DetectorName:  "codescan",
		ComponentName: "rsa-2048",
		Evidence:      []models.Evidence{{File: "main.go", LineStart: 1, LineEnd: 1, Snippet: ""}},
		Confidence:    0.9,
	}
	assets := NormalizeDetectionsToCrypto(uuid.Nil, []models.Detection{det})
	if len(assets) != 1 {
		t.Fatalf("expected 1 asset, got %d", len(assets))
	}
	if assets[0].Agility != "" {
		t.Fatalf("expected empty agility, got %q", assets[0].Agility)
	}
}

func TestNormalizeDetectionsToCrypto_EmptyNamePreserved(t *testing.T) {
	// detection with no component name should result in asset with empty Name
	det := models.Detection{
		ID:           uuid.Must(uuid.NewV4()),
		Language:     "go",
		DetectorName: "codescan",
		// ComponentName intentionally empty
		Evidence:   []models.Evidence{{File: "lib.c", LineStart: 1, LineEnd: 1, Snippet: ""}},
		Confidence: 0.5,
	}
	assets := NormalizeDetectionsToCrypto(uuid.Nil, []models.Detection{det})
	if len(assets) != 1 {
		t.Fatalf("expected 1 asset, got %d", len(assets))
	}
	if assets[0].Name != "" {
		t.Fatalf("expected empty Name, got %q", assets[0].Name)
	}
}

func dupDet(name, file string, line int, sigID string) models.Detection {
	return models.Detection{
		ID: uuid.Must(uuid.NewV4()), Language: "java", DetectorName: "codescan", ComponentName: name,
		Evidence:   []models.Evidence{{File: file, LineStart: line, LineEnd: line, Snippet: "x"}},
		Confidence: 0.5, Metadata: map[string]any{"signatureId": sigID},
	}
}

// Several signatures matching one algorithm at one file:line are one asset.
func TestNormalizeDetectionsToCrypto_DedupesSameAlgorithmAtSameLine(t *testing.T) {
	a, b, c := dupDet("RSA", "K.java", 5, "sig-a"), dupDet("rsa", "K.java", 5, "sig-b"), dupDet("RSA", "K.java", 5, "sig-a")
	b.Confidence = 0.9
	assets := NormalizeDetectionsToCrypto(uuid.Nil, []models.Detection{a, b, c})
	if len(assets) != 1 {
		t.Fatalf("got %d assets, want 1", len(assets))
	}
	ids, _ := assets[0].Metadata["signatureIds"].([]string)
	if len(ids) != 2 || ids[0] != "sig-a" || ids[1] != "sig-b" {
		t.Fatalf("signatureIds = %v, want [sig-a sig-b]", assets[0].Metadata["signatureIds"])
	}
	if assets[0].Confidence != 0.9 {
		t.Fatalf("confidence = %v, want max 0.9", assets[0].Confidence)
	}
	if a.Metadata["signatureIds"] != nil {
		t.Fatal("input detection metadata was mutated")
	}
}

func TestNormalizeDetectionsToCrypto_KeepsDistinctSites(t *testing.T) {
	dets := []models.Detection{
		dupDet("RSA", "K.java", 5, "s"),
		dupDet("RSA", "K.java", 6, "s"), // other line
		dupDet("RSA", "L.java", 5, "s"), // other file
		dupDet("AES", "K.java", 5, "s"), // other algorithm
		dupDet("RSA-GENERATEKEY", "K.java", 5, "s"),
	}
	if n := len(NormalizeDetectionsToCrypto(uuid.Nil, dets)); n != 5 {
		t.Fatalf("got %d assets, want 5", n)
	}
	// detections without evidence are never merged
	e1, e2 := dupDet("RSA", "", 0, "s"), dupDet("RSA", "", 0, "s")
	e1.Evidence, e2.Evidence = nil, nil
	if n := len(NormalizeDetectionsToCrypto(uuid.Nil, []models.Detection{e1, e2})); n != 2 {
		t.Fatalf("evidence-less detections merged: %d", n)
	}
}

func TestNormalizeDetectionsToCrypto_MergesEvidenceOfDuplicates(t *testing.T) {
	a, b, c := dupDet("RSA", "K.java", 5, "s1"), dupDet("RSA", "K.java", 5, "s2"), dupDet("RSA", "K.java", 5, "s3")
	a.Evidence[0].Snippet = "one"
	b.Evidence[0].Snippet = "two"
	c.Evidence[0].Snippet = "one" // exact duplicate of a's evidence
	assets := NormalizeDetectionsToCrypto(uuid.Nil, []models.Detection{a, b, c})
	if len(assets) != 1 {
		t.Fatalf("got %d assets, want 1", len(assets))
	}
	if n := len(assets[0].Evidence); n != 1 {
		t.Fatalf("evidence = %d entries, want 1 (unique by file and line): %+v", n, assets[0].Evidence)
	}
	if assets[0].Evidence[0].Snippet != "one" {
		t.Fatalf("first snippet must be kept, got %q", assets[0].Evidence[0].Snippet)
	}
	if len(a.Evidence) != 1 {
		t.Fatal("input evidence slice was mutated")
	}
}

func TestNormalizeDetectionsToCrypto_EmptyNamesNeverMerged(t *testing.T) {
	a, b := dupDet("", "K.java", 5, "s1"), dupDet("", "K.java", 5, "s2")
	if n := len(NormalizeDetectionsToCrypto(uuid.Nil, []models.Detection{a, b})); n != 2 {
		t.Fatalf("empty-name detections merged: %d assets", n)
	}
}

func TestNormalizeDetectionsToCrypto_SkipsHints(t *testing.T) {
	h := dupDet("pqc-hints", "K.java", 5, "pqc-hints")
	h.Metadata["hint"] = true
	r := dupDet("RSA", "K.java", 6, "s")
	assets := NormalizeDetectionsToCrypto(uuid.Nil, []models.Detection{h, r})
	if len(assets) != 1 || assets[0].Name != "RSA" {
		t.Fatalf("hint must not become an asset: %+v", assets)
	}
}

func TestNormalizeDetectionsToCrypto_KeepsNameAndDetectedName(t *testing.T) {
	d := dupDet("SHA256withRSA", "K.java", 5, "sig")
	d.Metadata["patternId"] = "signature-getinstance"
	assets := NormalizeDetectionsToCrypto(uuid.Nil, []models.Detection{d})
	if len(assets) != 1 {
		t.Fatalf("assets = %d", len(assets))
	}
	if assets[0].Name != "SHA256WITHRSA" {
		t.Fatalf("name = %q, want uppercased detected name (not the pattern id)", assets[0].Name)
	}
	if dn, _ := assets[0].Metadata["detectedName"].(string); dn != "SHA256withRSA" {
		t.Fatalf("detectedName = %q", dn)
	}
	if assets[0].Metadata["patternId"] != "signature-getinstance" {
		t.Fatal("patternId must stay in metadata for traceability")
	}
}

func TestMergeDuplicateAsset_HeuristicAndUsage(t *testing.T) {
	mk := func(h bool, conf float64, usage string) models.Detection {
		m := map[string]any{"signatureId": "s"}
		if h {
			m["heuristic"] = true
		}
		if usage != "" {
			m["usage"] = usage
		}
		return models.Detection{ID: uuid.Must(uuid.NewV4()), ComponentName: "RSA", Confidence: conf, Metadata: m,
			Evidence: []models.Evidence{{File: "a.go", LineStart: 3}}}
	}
	out := NormalizeDetectionsToCrypto(uuid.Nil, []models.Detection{mk(true, 0.5, ""), mk(true, 0.6, "signature")})
	if len(out) != 1 || out[0].Metadata["heuristic"] != true || out[0].Confidence != 0.6 || out[0].Usage != "signature" {
		t.Fatalf("both heuristic: %+v", out)
	}
	out = NormalizeDetectionsToCrypto(uuid.Nil, []models.Detection{mk(true, 0.5, ""), mk(false, 0.9, "")})
	if len(out) != 1 || out[0].Metadata["heuristic"] == true || out[0].Confidence != 0.9 {
		t.Fatalf("mixed: %+v", out)
	}
}
