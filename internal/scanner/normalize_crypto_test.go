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
