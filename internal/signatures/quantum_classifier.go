package signatures

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/mirastacklabs-ai/mirasec/internal/logging"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
)

// QuantumSignaturePattern holds a quantum signature pattern for export
type QuantumSignaturePattern struct {
	SignatureID string
	Value       string
	Match       string
	Metadata    map[string]any
}

// LoadQuantumSignatures loads all quantum-related signatures from the store and returns them as a map
// This is designed to avoid import cycles by returning data structures instead of calling into other packages
func LoadQuantumSignatures(ctx context.Context, st store.Store) error {
	sigs, err := st.ListSignatures(ctx, "endpointscan", 1000, 0)
	if err != nil {
		return err
	}

	cache := make(map[string][]QuantumSignaturePattern)

	for _, s := range sigs {
		// Only load quantum-related signatures
		if !strings.Contains(s.ID, "quantum") {
			continue
		}

		if s.PatternsJSON == "" {
			continue
		}

		var patterns []map[string]any
		if err := json.Unmarshal([]byte(s.PatternsJSON), &patterns); err != nil {
			logging.Logger.Warnw("failed to parse quantum signature patterns", "signatureId", s.ID, "error", err)
			continue
		}

		for _, p := range patterns {
			pattern := QuantumSignaturePattern{
				SignatureID: toString(p["signatureId"]),
				Value:       toString(p["value"]),
				Match:       toString(p["match"]),
			}

			// Extract metadata if present
			if meta, ok := p["metadata"].(map[string]any); ok {
				pattern.Metadata = meta
			}

			// Categorize by component type
			typeStr := toString(p["type"])
			if typeStr == "cipher_component" {
				cache[s.ID] = append(cache[s.ID], pattern)
			}
		}
	}

	logging.Logger.Infow("loaded quantum signatures", "count", len(cache))

	// Now we need to convert this to the format expected by endpoint
	// We'll expose a function to get the cache
	setQuantumCacheInEndpoint(cache)

	return nil
}

// setQuantumCacheInEndpoint sets the quantum signature cache in the endpoint package
// This is a temporary solution to avoid import cycles - ideally this would be refactored
// For now, we'll just log that signatures were loaded and let endpoint use its own cache
func setQuantumCacheInEndpoint(cache map[string][]QuantumSignaturePattern) {
	// This function can be extended later to call into endpoint.SetQuantumSignatures
	// For now, we'll store it in a package-level variable that endpoint can query
	quantumCache = cache
}

var quantumCache map[string][]QuantumSignaturePattern

// GetQuantumSignatureCache returns the loaded quantum signature cache
func GetQuantumSignatureCache() map[string][]QuantumSignaturePattern {
	return quantumCache
}
