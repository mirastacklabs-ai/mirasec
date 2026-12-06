package scanner

import (
	"context"
	"github.com/mirastacklabs-ai/mirasec/signatures"
	"strings"
	"time"

	uuid "github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/quantum"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

// NormalizeDetectionsToCrypto converts detector results into CryptoAsset objects.
// This is intentionally simple for the MVP: it maps ComponentName -> Name, sets
// AssetType to "algorithm" by default (signatures can override via metadata),
// and carries over evidence and confidence.
func NormalizeDetectionsToCrypto(scanID uuid.UUID, dets []models.Detection) []models.CryptoAsset {
	out := make([]models.CryptoAsset, 0, len(dets))
	for _, d := range dets {
		id := uuid.NewV5(models.NamespaceUUID, d.ID.String())
		assetType := "algorithm"
		// allow detectors to set assetType in metadata
		if d.Metadata != nil {
			if at, ok := d.Metadata["assetType"].(string); ok && at != "" {
				assetType = at
			}
		}

		// Normalize name for case-insensitive matching and set usage if provided
		name := d.ComponentName
		if name == "" && d.Metadata != nil {
			if n, ok := d.Metadata["name"].(string); ok {
				name = n
			}
		}
		// prefer the matching pattern's own id (e.g. "rsa-generatekey") over the
		// coarse signature id so the quantum policy can match on the algorithm;
		// the detector sets it only when no capture group supplied the name
		if d.Metadata != nil {
			if pid, ok := d.Metadata["patternId"].(string); ok && pid != "" {
				name = pid
			}
		}
		// normalize to an uppercase canonical form for matching in classifier
		normName := strings.ToUpper(name)

		usage := ""
		if d.Metadata != nil {
			if u, ok := d.Metadata["usage"].(string); ok && u != "" {
				usage = strings.ToLower(u)
			}
		}

		ca := models.CryptoAsset{
			ID:        id,
			ScanID:    scanID,
			AssetType: assetType,
			Name:      normName,
			Usage:     usage,
			Language:  d.Language,
			Module:    "",
			Evidence:  d.Evidence,
			// Default agility: empty when unknown to avoid noisy "unknown" labels in CBOM
			Agility:      "",
			Metadata:     d.Metadata,
			Confidence:   d.Confidence,
			DiscoveredAt: time.Now().UTC(),
		}
		out = append(out, ca)
	}
	return out
}

// ProduceCryptoAssetsAndFindings is a convenience function that converts detections
// into CryptoAssets and classifies them into QuantumFindings using a default policy.
// It returns the assets and the derived findings. Intended for MVP integration.
func ProduceCryptoAssetsAndFindings(scanID uuid.UUID, dets []models.Detection, policyPath string) ([]models.CryptoAsset, []models.QuantumFinding) {
	assets := NormalizeDetectionsToCrypto(scanID, dets)
	findings := make([]models.QuantumFinding, 0, len(assets))

	// Operator-provided policy file first; otherwise the policy embedded in the binary.
	var policy quantum.Policy
	if policyPath != "" {
		if pol, err := quantum.LoadPolicyFromFile(policyPath); err == nil {
			policy = pol
		} else {
			policy = embeddedPolicy()
		}
	} else {
		policy = embeddedPolicy()
	}
	classifier := quantum.NewClassifier(policy)

	for _, a := range assets {
		q := classifier.Classify(context.TODO(), a)
		findings = append(findings, q)
	}
	return assets, findings
}

// embeddedPolicy loads standards/quantum-policy.yaml from the embedded signatures,
// falling back to the built-in default policy if it cannot be parsed.
func embeddedPolicy() quantum.Policy {
	pol, err := quantum.LoadPolicyFromFS(signatures.FS, "standards/quantum-policy.yaml")
	if err != nil {
		return quantum.LoadDefaultPolicy()
	}
	return pol
}
