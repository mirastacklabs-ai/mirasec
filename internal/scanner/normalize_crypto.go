package scanner

import (
	"context"
	"fmt"
	"slices"
	"sort"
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
	// Several signatures can match the same algorithm on the same line (for
	// example the generic RSA and the Java-method signatures). One algorithm at
	// one file:line is one asset; the matching signature ids are merged.
	bySite := map[string]int{}
	for _, d := range dets {
		// hints (manifest/filename matches, patterns without a name) are recorded
		// by the detector but never become assets or findings
		if hint, _ := d.Metadata["hint"].(bool); hint {
			continue
		}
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
		// normalize to an uppercase canonical form for matching in classifier
		normName := strings.ToUpper(name)

		usage := ""
		if d.Metadata != nil {
			if u, ok := d.Metadata["usage"].(string); ok && u != "" {
				usage = strings.ToLower(u)
			}
		}

		if len(d.Evidence) > 0 && normName != "" {
			ev := d.Evidence[0]
			key := fmt.Sprintf("%s\x00%s\x00%s\x00%d", assetType, normName, ev.File, ev.LineStart)
			if i, dup := bySite[key]; dup {
				mergeDuplicateAsset(&out[i], d)
				continue
			}
			bySite[key] = len(out)
		}

		ca := models.CryptoAsset{
			ID:        id,
			ScanID:    scanID,
			AssetType: assetType,
			Name:      normName,
			Usage:     usage,
			Language:  d.Language,
			Module:    "",
			Evidence:  slices.Clone(d.Evidence),
			// Default agility: empty when unknown to avoid noisy "unknown" labels in CBOM
			Agility:      "",
			Metadata:     withDetectedName(cloneMetaWithSignatureIDs(d.Metadata), name),
			Confidence:   d.Confidence,
			DiscoveredAt: time.Now().UTC(),
		}
		out = append(out, ca)
	}
	return out
}

// withDetectedName records the name as the detector saw it (original case);
// the asset Name itself stays uppercased for the classifier.
func withDetectedName(m map[string]any, name string) map[string]any {
	if name == "" {
		return m
	}
	if m == nil {
		m = map[string]any{}
	}
	m["detectedName"] = name
	return m
}

// cloneMetaWithSignatureIDs copies m (never mutating the detection's map) and
// lists the detection's signature id under "signatureIds".
func cloneMetaWithSignatureIDs(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	c := make(map[string]any, len(m)+1)
	for k, v := range m {
		c[k] = v
	}
	if sid, ok := m["signatureId"].(string); ok && sid != "" {
		c["signatureIds"] = []string{sid}
	}
	return c
}

// mergeDuplicateAsset folds a duplicate detection of the same site into a:
// evidence is unioned (unique by file and line, the first snippet is kept), signature ids are unioned (sorted) and the highest confidence wins.
func mergeDuplicateAsset(a *models.CryptoAsset, d models.Detection) {
	for _, ev := range d.Evidence {
		if !slices.ContainsFunc(a.Evidence, func(have models.Evidence) bool {
			return have.File == ev.File && have.LineStart == ev.LineStart
		}) {
			a.Evidence = append(a.Evidence, ev)
		}
	}
	if d.Confidence > a.Confidence {
		a.Confidence = d.Confidence
	}
	// heuristic only while every merged detection is heuristic
	if h, _ := a.Metadata["heuristic"].(bool); h {
		if dh, _ := d.Metadata["heuristic"].(bool); !dh {
			delete(a.Metadata, "heuristic")
		}
	}
	if u, _ := a.Metadata["usage"].(string); u == "" && a.Usage == "" {
		if du, _ := d.Metadata["usage"].(string); du != "" {
			a.Usage = strings.ToLower(du)
		}
	}
	sid, _ := d.Metadata["signatureId"].(string)
	if sid == "" {
		return
	}
	if a.Metadata == nil {
		a.Metadata = map[string]any{}
	}
	ids, _ := a.Metadata["signatureIds"].([]string)
	if !slices.Contains(ids, sid) {
		ids = append(ids, sid)
		sort.Strings(ids)
	}
	a.Metadata["signatureIds"] = ids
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
			policy = quantum.LoadDefaultPolicy()
		}
	} else {
		policy = quantum.LoadDefaultPolicy()
	}
	classifier := quantum.NewClassifier(policy)

	for _, a := range assets {
		q := classifier.Classify(context.TODO(), a)
		findings = append(findings, q)
	}
	return assets, findings
}
