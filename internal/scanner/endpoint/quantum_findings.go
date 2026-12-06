package endpoint

import (
	"context"
	"fmt"

	"github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/logging"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

// GenerateQuantumFindings analyzes crypto assets for a scan and creates quantum findings
// This function should be called after cipher enumeration to generate vulnerability reports
func GenerateQuantumFindings(ctx context.Context, st store.Store, scanID uuid.UUID) error {
	// Retrieve all crypto assets for this scan
	assets, err := st.ListCryptoAssets(ctx, scanID, 1000, 0)
	if err != nil {
		return fmt.Errorf("failed to list crypto assets: %w", err)
	}

	findings := 0
	for _, asset := range assets {
		// Only process component-level crypto assets (not full cipher suites)
		componentType, hasComponent := asset.Metadata["component_type"].(string)
		if !hasComponent {
			continue
		}

		// Extract quantum safety classification from metadata
		quantumSafe, ok := asset.Metadata["quantum_safe"].(bool)
		if !ok {
			continue
		}

		reason, _ := asset.Metadata["quantum_reason"].(string)

		// Only create findings for quantum-vulnerable algorithms
		if !quantumSafe {
			finding := models.QuantumFinding{
				ID:                uuid.NewV5(models.NamespaceUUID, fmt.Sprintf("quantum-finding:%s:%s", scanID.String(), asset.ID.String())),
				ScanID:            scanID,
				AssetID:           asset.ID,
				Vulnerable:        true,
				Reason:            reason,
				Priority:          determinePriority(componentType),
				RecommendedTarget: "2030-01-01", // NIST recommended migration deadline
				TransitionMode:    "monitor",    // Default transition mode
				PolicyRefs:        determinePolicyRefs(componentType),
			}

			// Add derived metadata for richer reporting
			finding.DerivedMetadata = map[string]any{
				"algorithm_name": asset.Name,
				"component_type": componentType,
				"usage_context":  asset.Usage,
				"threat_model":   determineThreadModel(componentType),
			}

			// Create the finding in the store
			if err := st.CreateQuantumFinding(ctx, finding); err != nil {
				logging.Logger.Errorw("failed to create quantum finding", "assetId", asset.ID, "error", err)
				continue
			}
			findings++
		}
	}

	logging.Logger.Infow("generated quantum findings", "scanId", scanID, "count", findings)
	return nil
}

func determinePriority(componentType string) string {
	switch componentType {
	case "key_exchange", "authentication":
		return "P1" // High priority - vulnerable to Shor's algorithm
	case "hash", "encryption":
		return "P2" // Medium priority - symmetric crypto has longer timeline
	default:
		return "P3"
	}
}

func determineThreadModel(componentType string) string {
	switch componentType {
	case "key_exchange", "authentication":
		return "Shor's algorithm (exponential speedup)"
	case "hash", "encryption":
		return "Grover's algorithm (quadratic speedup)"
	default:
		return "Unknown"
	}
}

func determinePolicyRefs(componentType string) []string {
	switch componentType {
	case "key_exchange":
		return []string{"NIST-FIPS-203", "NIST-SP-800-56A"} // Kyber KEM standard + Key Exchange guidelines
	case "authentication":
		return []string{"NIST-FIPS-204", "NIST-FIPS-205", "NIST-SP-800-208"} // Dilithium, Falcon, SPHINCS+ + Hash-based signatures
	case "hash":
		return []string{"NIST-FIPS-180-4", "NIST-SP-800-107"} // SHA standards + Hash function guidelines
	case "encryption":
		return []string{"NIST-SP-800-57", "NIST-FIPS-197"} // Key management + AES standard
	default:
		return []string{"NIST-PQC-Standardization"} // General PQC reference
	}
}
