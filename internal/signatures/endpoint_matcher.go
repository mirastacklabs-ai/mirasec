package signatures

import (
	"context"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/scanner/endpoint"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

// matchHeaderPresence evaluates a single header_presence pattern against analysis
func matchHeaderPresence(analysis endpoint.HeaderAnalysis, pattern map[string]any) (bool, string) {
	val, _ := pattern["value"].(string)
	match, _ := pattern["match"].(string)
	if match == "" {
		match = "present"
	}
	// check header presence and values
	hv := analysis.Headers[val]
	present := len(hv) > 0
	switch match {
	case "present":
		return present, fmt.Sprintf("header %s present=%v", val, present)
	case "absent":
		return !present, fmt.Sprintf("header %s present=%v", val, present)
	case "contains":
		if !present {
			return false, fmt.Sprintf("header %s missing", val)
		}
		for _, h := range hv {
			if strings.Contains(h, pattern["value"].(string)) {
				return true, fmt.Sprintf("header %s contains value", val)
			}
		}
		return false, fmt.Sprintf("header %s does not contain value", val)
	case "equals":
		if !present {
			return false, fmt.Sprintf("header %s missing", val)
		}
		for _, h := range hv {
			if h == pattern["value"].(string) {
				return true, fmt.Sprintf("header %s equals value", val)
			}
		}
		return false, fmt.Sprintf("header %s does not equal value", val)
	case "regex":
		if !present {
			return false, fmt.Sprintf("header %s missing", val)
		}
		re := regexp.MustCompile(pattern["value"].(string))
		for _, h := range hv {
			if re.MatchString(h) {
				return true, fmt.Sprintf("header %s matches regex", val)
			}
		}
		return false, fmt.Sprintf("header %s regex not matched", val)
	default:
		return false, fmt.Sprintf("unsupported match '%s'", match)
	}
}

// MatchAndPersistHeaderSignatures loads signatures for endpointscan and applies them to HeaderAnalysis.
func MatchAndPersistHeaderSignatures(ctx context.Context, st store.Store, scanID uuid.UUID, endpoint string, analysis endpoint.HeaderAnalysis) (int, error) {
	// fetch signatures for endpointscan
	sigs, err := st.ListSignatures(ctx, "endpointscan", 100, 0)
	if err != nil {
		return 0, err
	}
	matched := 0
	for _, s := range sigs {
		// parse patterns
		var patterns []map[string]any
		if s.PatternsJSON == "" {
			continue
		}
		if err := json.Unmarshal([]byte(s.PatternsJSON), &patterns); err != nil {
			continue
		}
		allMatch := true
		evidence := map[string]any{"patternMatches": []any{}}
		for _, p := range patterns {
			typeStr, _ := p["type"].(string)
			switch typeStr {
			case "header_presence":
				ok, note := matchHeaderPresence(analysis, p)
				if !ok {
					allMatch = false
				}
				// append note
				pm := map[string]any{"type": "header_presence", "note": note}
				evidence["patternMatches"] = append(evidence["patternMatches"].([]any), pm)
			default:
				// skip non-header patterns in this matcher
				allMatch = false
			}
			if !allMatch {
				break
			}
		}
		if allMatch {
			matched++
			// persist a Detection
			det := models.Detection{
				ID:            uuid.NewV5(models.NamespaceUUID, fmt.Sprintf("signature-detection:%s:%s", endpoint, s.ID)),
				ScanID:        scanID,
				Language:      "endpointscan",
				DetectorName:  "endpoint-signature",
				ComponentName: s.ID,
				Evidence:      []models.Evidence{{File: endpoint}},
				Confidence:    1.0,
				Metadata:      map[string]any{"signatureId": s.ID, "signatureDescription": s.Description, "evidence": evidence},
			}
			_ = st.StoreDetection(ctx, det)
		}
	}
	return matched, nil
}

// MatchAndPersistTLSSignatures applies tls_version patterns to a set of ProtocolResult
func MatchAndPersistTLSSignatures(ctx context.Context, st store.Store, scanID uuid.UUID, endpoint string, results []endpoint.ProtocolResult) (int, error) {
	// fetch signatures
	sigs, err := st.ListSignatures(ctx, "endpointscan", 100, 0)
	if err != nil {
		return 0, err
	}
	matched := 0
	for _, s := range sigs {
		if s.PatternsJSON == "" {
			continue
		}
		var patterns []map[string]any
		if err := json.Unmarshal([]byte(s.PatternsJSON), &patterns); err != nil {
			continue
		}
		allMatch := true
		evidence := map[string]any{"patternMatches": []any{}}
		for _, p := range patterns {
			typeStr, _ := p["type"].(string)
			switch typeStr {
			case "tls_version":
				val, _ := p["value"].(string)
				found := false
				note := ""
				for _, r := range results {
					if r.Name == val {
						found = r.Supported
						note = fmt.Sprintf("protocol %s supported=%v", r.Name, r.Supported)
						break
					}
				}
				if !found {
					allMatch = false
				}
				pm := map[string]any{"type": "tls_version", "note": note}
				evidence["patternMatches"] = append(evidence["patternMatches"].([]any), pm)
			default:
				allMatch = false
			}
			if !allMatch {
				break
			}
		}
		if allMatch {
			matched++
			det := models.Detection{
				ID:            uuid.NewV5(models.NamespaceUUID, fmt.Sprintf("signature-detection:%s:%s", endpoint, s.ID)),
				ScanID:        scanID,
				Language:      "endpointscan",
				DetectorName:  "endpoint-signature",
				ComponentName: s.ID,
				Evidence:      []models.Evidence{{File: endpoint}},
				Confidence:    1.0,
				Metadata:      map[string]any{"signatureId": s.ID, "signatureDescription": s.Description, "evidence": evidence},
			}
			_ = st.StoreDetection(ctx, det)
		}
	}
	return matched, nil
}

// MatchAndPersistCipherSignatures applies cipher_suite patterns to a list of cipher names
func MatchAndPersistCipherSignatures(ctx context.Context, st store.Store, scanID uuid.UUID, endpoint string, cipherNames []string) (int, error) {
	sigs, err := st.ListSignatures(ctx, "endpointscan", 100, 0)
	if err != nil {
		return 0, err
	}
	matched := 0
	for _, s := range sigs {
		if s.PatternsJSON == "" {
			continue
		}
		var patterns []map[string]any
		if err := json.Unmarshal([]byte(s.PatternsJSON), &patterns); err != nil {
			continue
		}
		allMatch := true
		evidence := map[string]any{"patternMatches": []any{}}
		for _, p := range patterns {
			typeStr, _ := p["type"].(string)
			switch typeStr {
			case "cipher_suite":
				val, _ := p["value"].(string)
				match, _ := p["match"].(string)
				if match == "" {
					match = "present"
				}
				ok := false
				note := ""
				for _, cn := range cipherNames {
					switch match {
					case "present", "equals":
						if cn == val {
							ok = true
							note = fmt.Sprintf("cipher %s equals %s", cn, val)
							break
						}
					case "contains":
						if strings.Contains(cn, val) {
							ok = true
							note = fmt.Sprintf("cipher %s contains %s", cn, val)
							break
						}
					case "regex":
						re := regexp.MustCompile(val)
						if re.MatchString(cn) {
							ok = true
							note = fmt.Sprintf("cipher %s matches regex", cn)
							break
						}
					case "absent":
						// handled after loop by checking ok
					}
				}
				if match == "absent" {
					if ok {
						allMatch = false
					}
				} else {
					if !ok {
						allMatch = false
					}
				}
				pm := map[string]any{"type": "cipher_suite", "note": note}
				evidence["patternMatches"] = append(evidence["patternMatches"].([]any), pm)
			default:
				allMatch = false
			}
			if !allMatch {
				break
			}
		}
		if allMatch {
			matched++
			det := models.Detection{
				ID:            uuid.NewV5(models.NamespaceUUID, fmt.Sprintf("signature-detection:%s:%s", endpoint, s.ID)),
				ScanID:        scanID,
				Language:      "endpointscan",
				DetectorName:  "endpoint-signature",
				ComponentName: s.ID,
				Evidence:      []models.Evidence{{File: endpoint}},
				Confidence:    1.0,
				Metadata:      map[string]any{"signatureId": s.ID, "signatureDescription": s.Description, "evidence": evidence},
			}
			_ = st.StoreDetection(ctx, det)
		}
	}
	return matched, nil
}

// MatchAndPersistCertificateSignatures evaluates certificate patterns against CertificateAnalysis
func MatchAndPersistCertificateSignatures(ctx context.Context, st store.Store, scanID uuid.UUID, endpoint string, ca *endpoint.CertificateAnalysis) (int, error) {
	if ca == nil {
		return 0, nil
	}
	sigs, err := st.ListSignatures(ctx, "endpointscan", 100, 0)
	if err != nil {
		return 0, err
	}
	matched := 0
	leaf := ca.Leaf
	for _, s := range sigs {
		if s.PatternsJSON == "" {
			continue
		}
		var patterns []map[string]any
		if err := json.Unmarshal([]byte(s.PatternsJSON), &patterns); err != nil {
			continue
		}
		allMatch := true
		evidence := map[string]any{"patternMatches": []any{}}
		for _, p := range patterns {
			typeStr, _ := p["type"].(string)
			switch typeStr {
			case "certificate":
				// value expected to be an object with field/operator/value
				vobj, _ := p["value"].(map[string]any)
				field, _ := vobj["field"].(string)
				op, _ := vobj["operator"].(string)
				val := vobj["value"]
				ok := false
				note := ""
				switch field {
				case "selfSigned":
					b, _ := val.(bool)
					if op == "equals" {
						ok = (ca.IsSelfSigned == b)
						note = fmt.Sprintf("selfSigned=%v", ca.IsSelfSigned)
					}
				case "algorithm":
					vs, _ := val.(string)
					if strings.Contains(leaf.SignatureAlgorithm.String(), vs) {
						ok = true
						note = fmt.Sprintf("alg=%s", leaf.SignatureAlgorithm.String())
					}
				case "keySize":
					// attempt to get RSA key size
					switch pub := leaf.PublicKey.(type) {
					case *rsa.PublicKey:
						sz := pub.N.BitLen()
						// val expected number
						vn, _ := val.(float64)
						if op == "lt" {
							ok = float64(sz) < vn
							note = fmt.Sprintf("keySize=%d", sz)
						} else if op == "lte" {
							ok = float64(sz) <= vn
							note = fmt.Sprintf("keySize=%d", sz)
						} else if op == "gt" {
							ok = float64(sz) > vn
							note = fmt.Sprintf("keySize=%d", sz)
						} else if op == "gte" {
							ok = float64(sz) >= vn
							note = fmt.Sprintf("keySize=%d", sz)
						} else if op == "equals" {
							ok = float64(sz) == vn
							note = fmt.Sprintf("keySize=%d", sz)
						}
					default:
						// unsupported key type
						ok = false
						note = "unsupported key type for keySize"
					}
				default:
					ok = false
				}
				if !ok {
					allMatch = false
				}
				pm := map[string]any{"type": "certificate", "note": note}
				evidence["patternMatches"] = append(evidence["patternMatches"].([]any), pm)
			default:
				allMatch = false
			}
			if !allMatch {
				break
			}
		}
		if allMatch {
			matched++
			det := models.Detection{
				ID:            uuid.NewV5(models.NamespaceUUID, fmt.Sprintf("signature-detection:%s:%s", endpoint, s.ID)),
				ScanID:        scanID,
				Language:      "endpointscan",
				DetectorName:  "endpoint-signature",
				ComponentName: s.ID,
				Evidence:      []models.Evidence{{File: endpoint}},
				Confidence:    1.0,
				Metadata:      map[string]any{"signatureId": s.ID, "signatureDescription": s.Description, "evidence": evidence},
			}
			_ = st.StoreDetection(ctx, det)
		}
	}
	return matched, nil
}
