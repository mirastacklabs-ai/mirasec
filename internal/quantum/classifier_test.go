package quantum

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	uuid "github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

func TestLoadPolicyFromFile_EmptyPath(t *testing.T) {
	_, err := LoadPolicyFromFile("")
	if err == nil {
		t.Fatalf("expected error for empty path, got nil")
	}
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected os.ErrNotExist, got %v", err)
	}
}

func TestLoadPolicyFromFile_ParseYAML(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.yaml")
	yaml := `defaults:
  transitionMode: test-mode
  policyRefs: ["REF1"]
mappings:
  - match:
      assetType: algorithm
      nameEquals: RSA-TEST
    classify:
      vulnerable: true
      reason: public_key_shor
      priority: P0
      recommendedTarget: KYBER
      transitionMode: urgent
      notes: test-note
`
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatalf("write temp policy: %v", err)
	}

	p, err := LoadPolicyFromFile(path)
	if err != nil {
		t.Fatalf("LoadPolicyFromFile failed: %v", err)
	}
	if p.Defaults.TransitionMode != "test-mode" {
		t.Fatalf("unexpected transitionMode: %s", p.Defaults.TransitionMode)
	}
	if len(p.Defaults.PolicyRefs) != 1 || p.Defaults.PolicyRefs[0] != "REF1" {
		t.Fatalf("unexpected policy refs: %#v", p.Defaults.PolicyRefs)
	}
	if len(p.Mappings) != 1 {
		t.Fatalf("expected 1 mapping, got %d", len(p.Mappings))
	}
	m := p.Mappings[0]
	if m.Match.NameEquals != "RSA-TEST" {
		t.Fatalf("unexpected NameEquals: %s", m.Match.NameEquals)
	}
	if !m.Classify.Vulnerable || m.Classify.Reason != "public_key_shor" {
		t.Fatalf("unexpected classify: %#v", m.Classify)
	}
}

func TestLoadPolicyFromPaths_FallbackAndDefault(t *testing.T) {
	// non-existent then default
	p := LoadPolicyFromPaths([]string{"/no/such/path", ""})
	if p.Defaults.TransitionMode != "hybrid" {
		t.Fatalf("expected default policy transitionMode hybrid, got %s", p.Defaults.TransitionMode)
	}
	if len(p.Mappings) < 1 {
		t.Fatalf("expected default mappings, got none")
	}
}

func TestClassifier_Classify_MappingBehavior(t *testing.T) {
	// build a policy with a mapping that matches AnyNamePrefix and RecommendedTargetByUsage
	var pol Policy
	pol.Defaults.PolicyRefs = []string{"REFX"}
	var m Mapping
	m.Match.AssetType = "algorithm"
	m.Match.AnyNamePrefix = []string{"RSA", "ECDSA"}
	m.Classify.Vulnerable = true
	m.Classify.Reason = "public_key_shor"
	m.Classify.Priority = "P0"
	m.Classify.RecommendedTargetByUsage = map[string]string{"signature": "DILITHIUM"}
	m.Classify.Notes = "replace"
	pol.Mappings = []Mapping{m}

	c := NewClassifier(pol)

	asset := models.CryptoAsset{
		ID:        uuid.Must(uuid.NewV4()),
		ScanID:    uuid.Must(uuid.NewV4()),
		AssetType: "algorithm",
		Name:      "RSA-2048",
		Usage:     "signature",
	}
	q := c.Classify(context.Background(), asset)
	if !q.Vulnerable {
		t.Fatalf("expected vulnerable=true")
	}
	if q.Reason != "public_key_shor" {
		t.Fatalf("unexpected reason: %s", q.Reason)
	}
	if q.RecommendedTarget != "DILITHIUM" {
		t.Fatalf("expected recommended target DILITHIUM, got %s", q.RecommendedTarget)
	}
	if len(q.PolicyRefs) != 1 || q.PolicyRefs[0] != "REFX" {
		t.Fatalf("unexpected policy refs: %#v", q.PolicyRefs)
	}

	// test a name-equals mapping takes precedence
	var pol2 Policy
	var me Mapping
	me.Match.AssetType = "algorithm"
	me.Match.NameEquals = "SPECIAL-RSA"
	me.Classify.Vulnerable = true
	me.Classify.Reason = "special-case"
	pol2.Mappings = []Mapping{me}
	c2 := NewClassifier(pol2)
	asset2 := models.CryptoAsset{ID: uuid.Must(uuid.NewV4()), ScanID: uuid.Must(uuid.NewV4()), AssetType: "algorithm", Name: "SPECIAL-RSA", Usage: "signature"}
	q2 := c2.Classify(context.Background(), asset2)
	if q2.Reason != "special-case" {
		t.Fatalf("expected special-case reason, got %s", q2.Reason)
	}
}
