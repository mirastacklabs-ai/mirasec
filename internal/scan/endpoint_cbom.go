package scan

import (
	"context"
	"encoding/json"
	"fmt"

	uuid "github.com/gofrs/uuid/v5"

	"github.com/mirastacklabs-ai/mirasec/internal/logging"
	endpoint "github.com/mirastacklabs-ai/mirasec/internal/scanner/endpoint"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

// endpointCBOMBuilder is implemented by engines that can turn endpoint scan
// results into a CBOM (the CBOM engine).
type endpointCBOMBuilder interface {
	ProcessEndpoints(ctx context.Context, scanID uuid.UUID, project string, inputs []map[string]any) (string, error)
}

// endpointCBOMInput converts a stored endpoint scan report into the input map
// documented on CBOMEngine.ProcessEndpointScan: scanId, endpoint, protocols,
// cipherSuites and certificates.
func endpointCBOMInput(scanID uuid.UUID, r models.EndpointScanReport) (map[string]any, error) {
	protocols := []string{}
	ciphers := []string{}
	var assets []models.CryptoAsset
	if len(r.CryptoJson) > 0 {
		if err := json.Unmarshal(r.CryptoJson, &assets); err != nil {
			return nil, fmt.Errorf("decode crypto assets: %w", err)
		}
	}
	for _, a := range assets {
		switch a.AssetType {
		case "tls-protocol":
			// unsupported protocols are stored too (supported=false); skip them
			if sup, ok := a.Metadata["supported"].(bool); ok && !sup {
				continue
			}
			protocols = append(protocols, a.Name)
		case "cipher-suite":
			ciphers = append(ciphers, a.Name)
		}
	}
	certs := []map[string]any{}
	var rawCerts []map[string]any
	if len(r.CertificatesJson) > 0 {
		if err := json.Unmarshal(r.CertificatesJson, &rawCerts); err != nil {
			return nil, fmt.Errorf("decode certificates: %w", err)
		}
	}
	for _, m := range rawCerts {
		c := map[string]any{}
		if v, ok := m["algorithm"].(string); ok && v != "" {
			c["algorithm"] = v
		} else if v, ok := m["publicKeyAlgorithm"].(string); ok {
			c["algorithm"] = v
		}
		if v, ok := m["keySize"]; ok {
			c["keySize"] = v
		}
		if v, ok := m["signatureAlgorithm"].(string); ok {
			c["signatureAlgorithm"] = v
		}
		if v := dnString(m["subject"]); v != "" {
			c["subject"] = v
		}
		if v := dnString(m["issuer"]); v != "" {
			c["issuer"] = v
		}
		if v, ok := m["fingerprint"].(string); ok {
			c["fingerprint"] = v
		}
		certs = append(certs, c)
	}
	return map[string]any{
		"scanId":       scanID.String(),
		"endpoint":     r.Endpoint,
		"protocols":    protocols,
		"cipherSuites": ciphers,
		"certificates": certs,
	}, nil
}

// dnString renders a subject/issuer value that is either a string or the
// structured map the endpoint detector stores.
func dnString(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case map[string]any:
		if cn, ok := t["commonName"].(string); ok && cn != "" {
			return "CN=" + cn
		}
		if o, ok := t["organization"].(string); ok && o != "" {
			return "O=" + o
		}
	}
	return ""
}

// buildEndpointCBOM generates quantum findings for the finished endpoint scan
// and builds the CBOM from its report. It records the real CBOM ID in the job
// metadata.
func (pm *ProcessManager) buildEndpointCBOM(ctx context.Context, job models.ScanJob, rep models.EndpointScanReport) error {
	if pm.store == nil {
		return nil
	}
	if err := endpoint.GenerateQuantumFindings(ctx, pm.store, job.ID); err != nil {
		return fmt.Errorf("quantum findings: %w", err)
	}
	b, ok := pm.engine.(endpointCBOMBuilder)
	if !ok {
		return fmt.Errorf("endpoint cbom: engine cannot build a CBOM from endpoint results")
	}
	input, err := endpointCBOMInput(job.ID, rep)
	if err != nil {
		return fmt.Errorf("endpoint cbom: %w", err)
	}
	input["projectIdentifier"] = job.ProjectIdentifier
	cbomID, err := b.ProcessEndpoints(ctx, job.ID, job.ProjectIdentifier, []map[string]any{input})
	if err != nil {
		if cbomID != "" {
			// CBOM stored but its id could not be recorded in the job metadata
			logging.Logger.Errorw("endpoint cbom stored but id not recorded", "scanId", job.ID.String(), "cbomId", cbomID, "error", err)
		}
		return fmt.Errorf("endpoint cbom: %w", err)
	}
	// the engine records cbomId and cbomObjectId in the job metadata itself
	logging.Logger.Infow("endpoint cbom stored", "scanId", job.ID.String(), "cbomId", cbomID)
	return nil
}
