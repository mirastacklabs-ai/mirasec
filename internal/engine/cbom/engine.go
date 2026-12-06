package cbom

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	gogit "github.com/go-git/go-git/v5"
	uuid "github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/cache"
	"github.com/mirastacklabs-ai/mirasec/internal/engine"
	"github.com/mirastacklabs-ai/mirasec/internal/logging"
	gitpkg "github.com/mirastacklabs-ai/mirasec/internal/scan/git"
	"github.com/mirastacklabs-ai/mirasec/internal/scanner"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
	"github.com/mirastacklabs-ai/mirasec/pkg/cyclonedx"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

// CBOMEngine is a minimal implementation of engine.Engine used for the first
// iteration of the project. It intentionally does minimal work and can be
// expanded with scanner orchestration logic and persistence.
type CBOMEngine struct {
	scanner    *scanner.Manager
	store      store.Store
	cache      cache.CacheClient
	policyPath string
}

// analyzeCryptoAndQuantum removed; related logic is implemented inline in ProcessScan.

// New constructs a CBOM engine. Pass a non-nil store to have the engine
// persist canonical CBOM envelopes via the store API when they are produced.
func New(s store.Store, c cache.CacheClient, policyPath string) engine.Engine {
	return &CBOMEngine{scanner: scanner.NewManager(scanner.NewGoDetector(), scanner.NewPythonDetector()), store: s, cache: c, policyPath: policyPath}
}

func (c *CBOMEngine) Name() string { return "CBOMEngine" }

func (c *CBOMEngine) Start(ctx context.Context) error { return nil }

func (c *CBOMEngine) Stop(ctx context.Context) error { return nil }

func (c *CBOMEngine) ProcessScan(ctx context.Context, input any) (string, error) {
	if id, ok := c.handleBomPayload(input); ok {
		// If a BOM payload was provided directly, persist via store if available.
		if c.store != nil {
			if m, ok := input.(map[string]any); ok {
				// reconstruct BOM bytes
				var bomBytes []byte
				switch v := m["bom"].(type) {
				case string:
					bomBytes = []byte(v)
				case []byte:
					bomBytes = v
				case map[string]any:
					if b, err := json.Marshal(v); err == nil {
						bomBytes = b
					}
				}
				if len(bomBytes) > 0 {
					// determine scanID if provided
					var scanID uuid.UUID
					if sid, ok := m["scanId"].(string); ok && sid != "" {
						if parsed, err := uuid.FromString(sid); err == nil {
							scanID = parsed
						}
					}
					// If a projectIdentifier was provided as part of the engine input, use it when building the envelope
					proj := ""
					if p, ok := m["projectIdentifier"].(string); ok {
						proj = p
					}
					env, err := models.NewCBOMEnvelope(scanID, proj, bomBytes, time.Now().UTC(), "")
					if err == nil {
						if err := c.store.StoreCBOM(ctx, env); err == nil {
							// Persist final CBOM object id into scan metadata so clients can discover it
							_ = c.store.UpdateScanMetadata(ctx, env.ScanID, map[string]any{"cbomObjectId": env.ID.String()})
						}
					}
				}
			}
		}
		return id, nil
	}
	if m, ok := input.(map[string]any); ok {
		if repoVal, ok := m["repo"]; ok {
			if repoURL, ok := repoVal.(string); ok && repoURL != "" {
				return c.processRepo(ctx, m)
			}
		}
		if p, ok := m["path"].(string); ok && p != "" {
			return c.processRepo(ctx, m)
		}
	}
	id := fmt.Sprintf("cbom-scan:%v", input)
	return id, nil
}

func (c *CBOMEngine) handleBomPayload(input any) (string, bool) {
	m, ok := input.(map[string]any)
	if !ok {
		return "", false
	}
	bomVal, ok := m["bom"]
	if !ok {
		return "", false
	}
	var bomBytes []byte
	switch v := bomVal.(type) {
	case string:
		bomBytes = []byte(v)
	case []byte:
		bomBytes = v
	case map[string]any:
		b, err := json.Marshal(v)
		if err == nil {
			bomBytes = b
		}
	}
	if len(bomBytes) == 0 {
		return "", false
	}
	if h, err := cyclonedx.ComputeBomHash(bomBytes); err == nil {
		return fmt.Sprintf("cbom:%s", h), true
	}
	return "", false
}

func (c *CBOMEngine) processRepo(ctx context.Context, input map[string]any) (string, error) {
	// extract repo url from input
	repoURL := ""
	if rv, ok := input["repo"]; ok {
		if s, ok := rv.(string); ok {
			repoURL = s
		}
	}
	// A local path is scanned in place: no clone, no temp copy, no writes.
	localPath := ""
	if pv, ok := input["path"].(string); ok && pv != "" {
		abs, err := filepath.Abs(pv)
		if err != nil {
			return "", err
		}
		localPath = abs
		repoURL = ""
	}
	// create a temp workdir that embeds the repository name for easier tracing
	// derive a simple repo name from the repo URL and sanitize it
	repoName := "repo"
	if repoURL != "" && localPath == "" {
		repoName = strings.TrimSuffix(filepath.Base(repoURL), ".git")
		// sanitize to avoid path characters
		reSan := regexp.MustCompile(`[^a-zA-Z0-9._-]`)
		repoName = reSan.ReplaceAllString(repoName, "-")
		if repoName == "" {
			repoName = "repo"
		}
	}
	var tmp string
	if localPath != "" {
		fi, err := os.Stat(localPath)
		if err != nil {
			return "", err
		}
		if !fi.IsDir() {
			return "", fmt.Errorf("path %q is not a directory", localPath)
		}
		tmp = localPath
		logging.Logger.Infow("processing local path", "path", localPath)
	} else {
		var err error
		tmp, err = os.MkdirTemp("", fmt.Sprintf("cbom-clone-%s-", repoName))
		if err != nil {
			return "", err
		}
		defer func() { _ = os.RemoveAll(tmp) }()
		gs := gitpkg.New()
		if err := gs.Clone(ctx, repoURL, nil, tmp); err != nil {
			return "", err
		}
		logging.Logger.Infow("processing repo", "repo", repoURL, "workdir", tmp)
	}
	// Artifacts (the file->language map) never go into the scanned root.
	artifactDir, err := os.MkdirTemp("", "mirasec-artifacts-")
	if err != nil {
		return "", err
	}
	defer func() { _ = os.RemoveAll(artifactDir) }()
	components, err := c.scanner.Detect(ctx, tmp)
	if err != nil {
		return "", err
	}

	// parse scanId early so we can use it for deterministic bom-ref generation
	var scanID uuid.UUID
	if sid, ok := input["scanId"].(string); ok && sid != "" {
		if parsed, err := uuid.FromString(sid); err == nil {
			scanID = parsed
		}
	}

	// Run codescan detector to produce detections. Persist detections only when
	// a store is configured; but always run the detector so we can derive
	// cryptographic evidence even when persistence is disabled.
	var dets []models.Detection
	// scanID was parsed earlier (if provided) for deterministic bom-ref generation
	cd := scanner.NewCodescanDetector(c.store)
	cd.ArtifactDir = artifactDir
	dets, derr := cd.Detect(ctx, tmp)
	if derr != nil {
		return "", derr
	}
	// Attempt to load the file->language mapping produced by the codescan detector
	fileLangPath := filepath.Join(artifactDir, "mirasec_file_languages.json")
	fileLang := map[string]string{}
	if b, err := os.ReadFile(fileLangPath); err == nil {
		_ = json.Unmarshal(b, &fileLang)
	}
	// If cache is configured and we have a scanId, stage the mapping in the cache for large monorepos
	if c.cache != nil {
		if sid, ok := input["scanId"].(string); ok && sid != "" {
			// best-effort: store mapping under scan id
			_ = c.cache.StageFileLanguages(ctx, sid, fileLang)
		}
	}

	if c.store != nil {
		if scanID == uuid.Nil && len(dets) > 0 {
			logging.Logger.Warnw("codescan: detections produced but no scanId provided; set input[\"scanId\"] to attribute detections", "repo", repoURL)
		}
	}
	// Normalize evidence file paths to be repository-relative (do not leak the
	// temp path), before anything is persisted.
	for di := range dets {
		for ei := range dets[di].Evidence {
			ef := dets[di].Evidence[ei].File
			if ef == "" {
				continue
			}
			if filepath.IsAbs(ef) {
				if rel, err := filepath.Rel(tmp, ef); err == nil && !strings.HasPrefix(rel, "..") {
					dets[di].Evidence[ei].File = filepath.ToSlash(rel)
				} else {
					// fallback to basename to avoid leaking tmp path
					dets[di].Evidence[ei].File = filepath.Base(ef)
				}
			}
		}
	}
	for _, det := range dets {
		if c.store != nil {
			// set scan id and persist
			if scanID != uuid.Nil {
				det.ScanID = scanID
			}
			if err := c.store.StoreDetection(ctx, det); err != nil {
				// Log and continue; don't fail the whole scan because of persistence errors
				file := ""
				snippet := ""
				if len(det.Evidence) > 0 {
					file = det.Evidence[0].File
					snippet = det.Evidence[0].Snippet
				}
				logging.Logger.Errorw("failed to persist detection", "signature", det.ComponentName, "file", file, "snippet", snippet, "error", err)
			}
		}
		// convert detection to Component and append for visibility / crypto evidence
		components = append(components, scanner.Component{
			Type:        "library",
			Language:    det.Language,
			Name:        det.ComponentName,
			Description: det.DetectorName,
		})
	}
	// analyze cryptographic assets and compute a quantum readiness summary
	// Use the scanner normalization + classifier to produce structured crypto assets and findings.
	var cryptAssets []map[string]any
	var qr map[string]any
	if len(dets) > 0 {
		// produce assets and findings using scanner helper
		assets, findings := scanner.ProduceCryptoAssetsAndFindings(scanID, dets, c.policyPath)

		// Persist assets and findings as first-class objects when a store is configured.
		if c.store != nil {
			for _, a := range assets {
				if err := c.store.CreateCryptoAsset(ctx, a); err != nil {
					logging.Logger.Errorw("failed to persist crypto asset", "name", a.Name, "error", err)
				}
			}
			for _, f := range findings {
				if err := c.store.CreateQuantumFinding(ctx, f); err != nil {
					logging.Logger.Errorw("failed to persist quantum finding", "assetId", f.AssetID, "error", err)
				}
			}
		}
		// convert assets to generic maps for inclusion in BOM metadata
		for _, a := range assets {
			// include the asset id so consumers can correlate findings -> asset -> evidence
			m := map[string]any{"id": a.ID.String(), "name": a.Name, "assetType": a.AssetType, "language": a.Language, "confidence": a.Confidence}
			if a.Metadata != nil {
				m["metadata"] = a.Metadata
			}
			if len(a.Evidence) > 0 {
				m["evidence"] = a.Evidence
			}
			cryptAssets = append(cryptAssets, m)
		}
		// build a small quantum readiness summary from findings
		vulnerable := []string{}
		for _, f := range findings {
			if f.Vulnerable {
				vulnerable = append(vulnerable, f.AssetID.String())
			}
		}
		score := "resistant-or-unknown"
		if len(vulnerable) > 0 {
			score = "vulnerable"
		}
		qr = map[string]any{"score": score, "vulnerable": vulnerable, "recommendation": "Consider migrating vulnerable classical algorithms to post-quantum equivalents where practical", "findings": findings}
	} else {
		cryptAssets, qr = nil, map[string]any{"score": "unknown", "notes": "no crypto detections"}
	}

	// Convert incoming components into maps for flexible post-processing
	componentMaps := make([]map[string]any, 0, len(components))
	for _, comp := range components {
		componentMaps = append(componentMaps, comp.ToMap())
	}

	// Post-process components: dedupe, classify crypto assets, attach cryptoProperties
	enriched := make([]map[string]any, 0, len(componentMaps)+len(cryptAssets))
	seen := map[string]bool{}

	// prepare quick lookup of analyzed crypto assets by lowercase name/algorithm
	cryptoLookup := map[string]map[string]any{}
	for _, a := range cryptAssets {
		if alg, ok := a["algorithm"].(string); ok && alg != "" {
			k := strings.ToLower(alg)
			cryptoLookup[k] = a
			// also add normalized key without separators for flexible matching
			nk := strings.ReplaceAll(strings.ReplaceAll(k, "-", ""), "_", "")
			cryptoLookup[nk] = a
		}
		if compName, ok := a["component"].(string); ok && compName != "" {
			k := strings.ToLower(compName)
			cryptoLookup[k] = a
			nk := strings.ReplaceAll(strings.ReplaceAll(k, "-", ""), "_", "")
			cryptoLookup[nk] = a
		}
	}

	// Helper to canonicalize algorithm names into richer cryptoProperties
	canonicalizeAlgorithm := func(name string, keyLength any) map[string]any {
		cp := map[string]any{"assetType": "algorithm"}
		algProps := map[string]any{}
		lname := strings.ToLower(name)
		// normalize common variants
		lname = strings.ReplaceAll(lname, "_", "")
		lname = strings.ReplaceAll(lname, "-", "")

		// helper to get parameterSetIdentifier from keyLength
		getParam := func() string {
			if keyLength == nil {
				return ""
			}
			switch v := keyLength.(type) {
			case int:
				return fmt.Sprintf("%d", v)
			case int32:
				return fmt.Sprintf("%d", v)
			case int64:
				return fmt.Sprintf("%d", v)
			case float64:
				return fmt.Sprintf("%d", int(v))
			case string:
				return v
			default:
				return ""
			}
		}

		// mapping table (small) - keys are normalized lower-case names without separators
		var oid string
		switch {
		case strings.HasPrefix(lname, "sha256") || lname == "sha256":
			algProps["primitive"] = "hash"
			algProps["parameterSetIdentifier"] = "256"
			algProps["cryptoFunctions"] = []string{"digest"}
			oid = "2.16.840.1.101.3.4.2.1"
		case strings.HasPrefix(lname, "sha384") || lname == "sha384":
			algProps["primitive"] = "hash"
			algProps["parameterSetIdentifier"] = "384"
			algProps["cryptoFunctions"] = []string{"digest"}
			oid = "2.16.840.1.101.3.4.2.2"
		case strings.HasPrefix(lname, "sha224") || lname == "sha224":
			algProps["primitive"] = "hash"
			algProps["parameterSetIdentifier"] = "224"
			algProps["cryptoFunctions"] = []string{"digest"}
			oid = "2.16.840.1.101.3.4.2.4"
		case strings.HasPrefix(lname, "sha512") || lname == "sha512":
			algProps["primitive"] = "hash"
			algProps["parameterSetIdentifier"] = "512"
			algProps["cryptoFunctions"] = []string{"digest"}
			oid = "2.16.840.1.101.3.4.2.3"
		case strings.HasPrefix(lname, "sha1") || lname == "sha1":
			algProps["primitive"] = "hash"
			algProps["parameterSetIdentifier"] = "160"
			algProps["cryptoFunctions"] = []string{"digest"}
			// common SHA1 OID
			oid = "1.3.14.3.2.26"
		case strings.HasPrefix(lname, "sha3") || strings.HasPrefix(lname, "sha-3"):
			algProps["primitive"] = "hash"
			algProps["cryptoFunctions"] = []string{"digest"}
			// map SHA3 variants
			if strings.Contains(lname, "224") {
				algProps["parameterSetIdentifier"] = "224"
				oid = "2.16.840.1.101.3.4.2.7"
			} else if strings.Contains(lname, "256") {
				algProps["parameterSetIdentifier"] = "256"
				oid = "2.16.840.1.101.3.4.2.8"
			} else if strings.Contains(lname, "384") {
				algProps["parameterSetIdentifier"] = "384"
				oid = "2.16.840.1.101.3.4.2.9"
			} else if strings.Contains(lname, "512") {
				algProps["parameterSetIdentifier"] = "512"
				oid = "2.16.840.1.101.3.4.2.10"
			}
		case strings.HasPrefix(lname, "shake"):
			algProps["primitive"] = "hash"
			algProps["cryptoFunctions"] = []string{"digest"}
			// SHAKE (extendable-output) OIDs (shake128/shake256)
			if strings.Contains(lname, "128") {
				oid = "2.16.840.1.101.3.4.2.11"
			} else if strings.Contains(lname, "256") {
				oid = "2.16.840.1.101.3.4.2.12"
			}
		case strings.HasPrefix(lname, "hmacsha512") || strings.HasPrefix(lname, "hmacha512"):
			algProps["primitive"] = "mac"
			algProps["cryptoFunctions"] = []string{"tag"}
			oid = "1.2.840.113549.2.11"
		case strings.HasPrefix(lname, "hmacsha384") || strings.HasPrefix(lname, "hmacha384"):
			algProps["primitive"] = "mac"
			algProps["cryptoFunctions"] = []string{"tag"}
			oid = "1.2.840.113549.2.10"
		case strings.HasPrefix(lname, "hmacsha256") || strings.HasPrefix(lname, "hmacha256"):
			algProps["primitive"] = "mac"
			algProps["cryptoFunctions"] = []string{"tag"}
			oid = "1.2.840.113549.2.9"
		case strings.HasPrefix(lname, "hmacsha224") || strings.HasPrefix(lname, "hmacha224"):
			algProps["primitive"] = "mac"
			algProps["cryptoFunctions"] = []string{"tag"}
			oid = "1.2.840.113549.2.8"
		case strings.HasPrefix(lname, "hmacsha1") || strings.HasPrefix(lname, "hmacha1"):
			algProps["primitive"] = "mac"
			algProps["cryptoFunctions"] = []string{"tag"}
			oid = "1.2.840.113549.2.7"
		case strings.HasPrefix(lname, "rsa"):
			algProps["primitive"] = "pke"
			algProps["cryptoFunctions"] = []string{"keygen"}
			if p := getParam(); p != "" {
				algProps["parameterSetIdentifier"] = p
			}
			oid = "1.2.840.113549.1.1.1"
			// special cases: RSA-PSS and OAEP variants
			if strings.Contains(lname, "pss") {
				oid = "1.2.840.113549.1.1.10"
			}
			if strings.Contains(lname, "oaep") {
				// OAEP is an encryption padding mode; hint at encryption functionality
				algProps["cryptoFunctions"] = append(algProps["cryptoFunctions"].([]string), "encryption")
			}
		case strings.HasPrefix(lname, "dsa"):
			algProps["primitive"] = "signature"
			algProps["cryptoFunctions"] = []string{"keygen"}
			if p := getParam(); p != "" {
				algProps["parameterSetIdentifier"] = p
			}
			oid = "1.2.840.10040.4.1"
		case strings.HasPrefix(lname, "ecdsa") || strings.HasPrefix(lname, "ec"):
			algProps["primitive"] = "pke"
			algProps["cryptoFunctions"] = []string{"keygen"}
			if p := getParam(); p != "" {
				algProps["parameterSetIdentifier"] = p
			}
			// map common curve names to OIDs when present in the name
			if strings.Contains(lname, "p-256") || strings.Contains(lname, "secp256r1") || strings.Contains(lname, "prime256v1") {
				oid = "1.2.840.10045.3.1.7"
			} else if strings.Contains(lname, "p-384") || strings.Contains(lname, "secp384r1") {
				oid = "1.3.132.0.34"
			} else if strings.Contains(lname, "p-521") || strings.Contains(lname, "secp521r1") {
				oid = "1.3.132.0.35"
			}
		case strings.HasPrefix(lname, "ed25519"):
			algProps["primitive"] = "signature"
			algProps["cryptoFunctions"] = []string{"sig"}
		case strings.HasPrefix(lname, "ed448"):
			algProps["primitive"] = "signature"
			algProps["cryptoFunctions"] = []string{"sig"}
			// EdDSA OIDs
			if strings.Contains(lname, "ed25519") {
				oid = "1.3.101.112"
			} else if strings.Contains(lname, "ed448") {
				oid = "1.3.101.113"
			}
		case strings.HasPrefix(lname, "aes"):
			algProps["primitive"] = "block-cipher"
			if p := getParam(); p != "" {
				algProps["parameterSetIdentifier"] = p
			}
			// map common AES mode OIDs when mode appears in name
			if strings.Contains(lname, "cbc") {
				switch algProps["parameterSetIdentifier"] {
				case "128":
					oid = "2.16.840.1.101.3.4.1.2"
				case "192":
					oid = "2.16.840.1.101.3.4.1.22"
				case "256":
					oid = "2.16.840.1.101.3.4.1.42"
				}
			} else if strings.Contains(lname, "gcm") {
				switch algProps["parameterSetIdentifier"] {
				case "128":
					oid = "2.16.840.1.101.3.4.1.6"
				case "192":
					oid = "2.16.840.1.101.3.4.1.26"
				case "256":
					oid = "2.16.840.1.101.3.4.1.46"
				}
			} else if strings.Contains(lname, "ecb") {
				// AES-ECB OIDs per key size
				switch algProps["parameterSetIdentifier"] {
				case "128":
					oid = "2.16.840.1.101.3.4.1.1"
				case "192":
					oid = "2.16.840.1.101.3.4.1.21"
				case "256":
					oid = "2.16.840.1.101.3.4.1.41"
				}
			}
		default:
			// fallback: mark as other
			algProps["primitive"] = "other"
		}

		if len(algProps) > 0 {
			cp["algorithmProperties"] = algProps
		}
		if oid != "" {
			cp["oid"] = oid
		}
		return cp
	}

	// Helper to create deterministic bom-ref using scanID + repoURL + name
	makeBomRef := func(name string) string {
		base := name
		if repoURL != "" {
			base = fmt.Sprintf("%s|%s", repoURL, name)
		}
		if scanID != uuid.Nil {
			base = fmt.Sprintf("%s|%s", scanID.String(), base)
		}
		u := uuid.NewV5(uuid.Nil, base)
		return u.String()
	}

	// If no cryptographic assets were discovered, avoid heuristic classification
	// of components as cryptographic assets. This prevents noisy "unknown" or
	// speculative entries when there is no evidence of crypto usage in the
	// scan. The detection-driven path (cryptoLookup) remains active when
	// cryptAssets is non-empty.

	for _, comp := range componentMaps {
		name, _ := comp["name"].(string)
		lname := strings.ToLower(name)
		lnameNorm := strings.ReplaceAll(strings.ReplaceAll(lname, "-", ""), "_", "")

		// Skip noisy aggregator signature components when we already have crypto assets
		if strings.Contains(lname, "java-crypto") && len(cryptAssets) > 0 {
			continue
		}

		// if this component matches a crypto asset, convert and enrich it
		// try strict then normalized lookup
		var a map[string]any
		var ok bool
		if a, ok = cryptoLookup[lname]; !ok {
			a, ok = cryptoLookup[lnameNorm]
		}
		if ok {
			comp["type"] = "cryptographic-asset"
			// attach cryptoProperties using canonicalization helper
			algName := name
			if aAlg, ok2 := a["algorithm"].(string); ok2 && aAlg != "" {
				algName = aAlg
			}
			cp := canonicalizeAlgorithm(algName, a["keyLength"])
			if len(cp) > 0 {
				comp["cryptoProperties"] = cp
			}
			// prefer evidence from analyzed asset if not present
			if comp["evidence"] == nil {
				if ev, ok := a["evidence"]; ok {
					comp["evidence"] = ev
				}
			}
		} else {
			// only attempt heuristic classification when we have some crypto assets
			// discovered by detectors; otherwise skip to avoid noisy/logging of
			// speculative cryptographic-asset components.
			if shouldClassifyAsCrypto(name, cryptAssets) {
				comp["type"] = "cryptographic-asset"
				// canonicalize heuristically
				if cp := canonicalizeAlgorithm(name, nil); len(cp) > 0 {
					comp["cryptoProperties"] = cp
				} else {
					comp["cryptoProperties"] = map[string]any{"algorithm": name}
				}
			}
		}

		// generate deterministic bom-ref for component
		if comp["bom-ref"] == nil {
			if br := makeBomRef(name); br != "" {
				comp["bom-ref"] = br
			}
		}

		key := fmt.Sprintf("%s|%s", comp["type"], strings.ToLower(name))
		if seen[key] {
			continue
		}
		seen[key] = true
		enriched = append(enriched, comp)
	}

	// Ensure all analyzed cryptAssets are represented as components
	for _, a := range cryptAssets {
		// determine canonical name (prefer algorithm then component)
		name := ""
		if v, ok := a["algorithm"].(string); ok && v != "" {
			name = v
		} else if v, ok := a["component"].(string); ok && v != "" {
			name = v
		}
		// Skip assets without a usable name to avoid adding spurious "unknown" components
		if name == "" {
			continue
		}
		key := fmt.Sprintf("%s|%s", "cryptographic-asset", strings.ToLower(name))
		if seen[key] {
			continue
		}
		compMap := map[string]any{"type": "cryptographic-asset", "name": name}
		if ev, ok := a["evidence"]; ok {
			compMap["evidence"] = ev
		}
		// canonicalize cryptoProperties for asset
		algName := name
		if aAlg, ok := a["algorithm"].(string); ok && aAlg != "" {
			algName = aAlg
		}
		if cp := canonicalizeAlgorithm(algName, a["keyLength"]); len(cp) > 0 {
			compMap["cryptoProperties"] = cp
		}
		if br := makeBomRef(name); br != "" {
			compMap["bom-ref"] = br
		}
		enriched = append(enriched, compMap)
		seen[key] = true
	}

	componentMaps = enriched
	// When no components were detected, leave the components array empty instead of
	// inserting a placeholder {"name":"unknown""} which pollutes CBOM outputs.
	// Build CycloneDX BOM and enrich with mirasec-specific metadata
	bom := map[string]any{
		"bomFormat":   "CycloneDX",
		"specVersion": "1.6",
		"components":  componentMaps,
	}
	// attach file->language mapping to metadata.properties (the schema allows no
	// vendor keys at the top level), keyed by path relative to the scan root
	// (never absolute)
	var langProp map[string]string
	if len(fileLang) > 0 {
		rel := make(map[string]string, len(fileLang))
		for p, l := range fileLang {
			if r, err := filepath.Rel(tmp, p); err == nil && !strings.HasPrefix(r, "..") {
				p = filepath.ToSlash(r)
			} else {
				p = filepath.Base(p)
			}
			rel[p] = l
		}
		langProp = rel
	}
	ws := cd.WalkStats
	props := []map[string]any{
		{"name": "mirasec:walk.files", "value": strconv.Itoa(ws.Files)},
		{"name": "mirasec:walk.skippedDirs", "value": strconv.Itoa(ws.SkippedDirs)},
		{"name": "mirasec:walk.skippedLarge", "value": strconv.Itoa(ws.SkippedLarge)},
		{"name": "mirasec:walk.skippedUnreadable", "value": strconv.Itoa(ws.SkippedUnreadable)},
		{"name": "mirasec:walk.skippedSymlinks", "value": strconv.Itoa(ws.SkippedSymlinks)},
	}
	if localPath != "" {
		props = append(props, map[string]any{"name": "mirasec:source.name", "value": filepath.Base(localPath)})
		if r, err := gogit.PlainOpen(localPath); err == nil {
			if head, err := r.Head(); err == nil {
				props = append(props, map[string]any{"name": "mirasec:source.commit", "value": head.Hash().String()})
			}
		}
	}
	if langProp != nil {
		props = appendJSONProp(props, "mirasec:file-languages", langProp)
	}
	if len(cryptAssets) > 0 {
		props = appendJSONProp(props, "mirasec:cryptographic-assets", cryptAssets)
	}
	if len(qr) > 0 {
		props = appendJSONProp(props, "mirasec:quantum-readiness", qr)
	}
	bom["metadata"] = map[string]any{"properties": props}
	b, err := json.Marshal(bom)
	if err != nil {
		return "", err
	}
	h, err := cyclonedx.ComputeBomHash(b)
	if err != nil {
		return "", err
	}
	cbomID := fmt.Sprintf("cbom:%s", h)
	// Persist canonical CBOMEnvelope via store if available. Use scanId from
	// input when present.
	if c.store != nil {
		var scanID uuid.UUID
		if sid, ok := input["scanId"].(string); ok && sid != "" {
			if parsed, err := uuid.FromString(sid); err == nil {
				scanID = parsed
			}
		}
		proj := ""
		if p, ok := input["projectIdentifier"].(string); ok {
			proj = p
		}
		env, err := models.NewCBOMEnvelope(scanID, proj, b, time.Now().UTC(), repoURL)
		if err == nil {
			// attach quantum readiness summary into envelope metadata for storage
			if env.Metadata == nil {
				env.Metadata = map[string]any{}
			}
			if len(qr) > 0 {
				env.Metadata["quantumReadiness"] = qr
			}
			if len(cryptAssets) > 0 {
				env.Metadata["cryptographicAssets"] = cryptAssets
			}
			// gitUrl is stored on the envelope directly (set when the envelope was created)
			// persist both CBOM envelope and a summary quantum readiness property for fast queries
			if err := c.store.StoreCBOM(ctx, env); err != nil {
				logging.Logger.Errorw("failed to store cbom", "error", err)
				return "", fmt.Errorf("store cbom: %w", err)
			}
			// The temporary clone directory is removed by the deferred cleanup
			// above; a local path is the user's own folder and is never removed.
			// store quantum readiness summary separately in scan metadata for quick UI access
			if scanID != uuid.Nil {
				// Only update scan metadata if the ScanJob exists; avoid creating orphan scan records.
				if sj, err := c.store.GetScanJob(ctx, scanID); err == nil && sj != nil {
					// include gitUrl (when available) in scan metadata and CBOM metadata for traceability
					meta := map[string]any{"quantumReadiness": qr, "walkStats": cd.WalkStats}
					if repoURL != "" {
						meta["gitUrl"] = repoURL
					}
					_ = c.store.UpdateScanMetadata(ctx, scanID, meta)
					// CBOM envelope metadata already includes gitUrl when repoURL was available
				}
			}
		}
	}
	return cbomID, nil
}

// ProcessEndpointScan accepts endpoint-specific scan results and converts them
// into a CycloneDX CBOM envelope with cryptographic assets mapped from the
// provided protocols, cipher suites, and certificates. The input map should
// contain keys: "scanId" (string uuid), "endpoint" (string), "protocols"
// ([]string), "cipherSuites" ([]string), "certificates" ([]map[string]any).
// It is ProcessEndpoints over a single endpoint.
func (c *CBOMEngine) ProcessEndpointScan(ctx context.Context, input map[string]any) (string, error) {
	var scanID uuid.UUID
	if sid, ok := input["scanId"].(string); ok && sid != "" {
		if parsed, err := uuid.FromString(sid); err == nil {
			scanID = parsed
		}
	}
	proj, _ := input["projectIdentifier"].(string)
	return c.ProcessEndpoints(ctx, scanID, proj, []map[string]any{input})
}

// ProcessEndpoints builds one CBOM over N endpoint inputs. Each input has the
// keys ProcessEndpointScan documents. Components with the same type and name
// are merged across endpoints and list every endpoint as an occurrence. The
// returned ID is the stored envelope ID (or "cbom:<hash>" without a store).
func (c *CBOMEngine) ProcessEndpoints(ctx context.Context, scanID uuid.UUID, project string, inputs []map[string]any) (string, error) {
	var (
		components  []map[string]any
		byRef       = map[string]int{}
		cryptAssets = make([]map[string]any, 0)
		assetIdx    = map[uuid.UUID]int{}
		handshakes  []any
		chains      []any
		vulns       []any
	)
	for _, input := range inputs {
		endpoint, _ := input["endpoint"].(string)
		comps, assets := endpointComponents(scanID, input)
		for _, comp := range comps {
			ref, _ := comp["bom-ref"].(string)
			if idx, dup := byRef[ref]; dup {
				mergeOccurrences(components[idx], comp)
				continue
			}
			byRef[ref] = len(components)
			components = append(components, comp)
		}
		for _, a := range assets {
			if idx, dup := assetIdx[a.ID]; dup {
				// same asset on another endpoint: record that endpoint too
				if endpoint != "" {
					ev, _ := cryptAssets[idx]["evidence"].([]map[string]any)
					cryptAssets[idx]["evidence"] = append(ev, map[string]any{"endpoint": endpoint})
				}
				continue
			}
			assetIdx[a.ID] = len(cryptAssets)
			m := map[string]any{"id": a.ID.String(), "name": a.Name, "assetType": a.AssetType}
			if endpoint != "" {
				m["evidence"] = []map[string]any{{"endpoint": endpoint}}
			}
			if len(a.Metadata) > 0 {
				m["metadata"] = a.Metadata
			}
			cryptAssets = append(cryptAssets, m)
		}
		if h, ok := input["handshake"]; ok {
			handshakes = append(handshakes, h)
		}
		if ch, ok := input["certificateChain"]; ok {
			chains = append(chains, ch)
		}
		if v, ok := input["vulnerabilities"]; ok {
			vulns = append(vulns, v)
		}
	}
	if components == nil {
		components = []map[string]any{}
	}

	bom := map[string]any{"bomFormat": "CycloneDX", "specVersion": "1.6", "components": components}
	// mirasec extras live in metadata.properties (JSON-encoded values): the
	// schema allows no vendor keys at the top level. A single endpoint keeps the
	// flat shape.
	var props []map[string]any
	if len(cryptAssets) > 0 {
		props = appendJSONProp(props, "mirasec:cryptographic-assets", cryptAssets)
	}
	var tlsHandshake, certChain any
	if len(handshakes) == 1 {
		tlsHandshake = handshakes[0]
	} else if len(handshakes) > 1 {
		tlsHandshake = handshakes
	}
	if len(chains) == 1 {
		certChain = chains[0]
	} else if len(chains) > 1 {
		certChain = chains
	}
	if tlsHandshake != nil {
		props = appendJSONProp(props, "mirasec:tls-handshake", tlsHandshake)
	}
	if certChain != nil {
		props = appendJSONProp(props, "mirasec:certificate-chain", certChain)
	}
	if len(props) > 0 {
		bom["metadata"] = map[string]any{"properties": props}
	}

	b, err := json.Marshal(bom)
	if err != nil {
		return "", err
	}
	h, err := cyclonedx.ComputeBomHash(b)
	if err != nil {
		return "", err
	}
	cbomID := fmt.Sprintf("cbom:%s", h)
	if c.store == nil {
		return cbomID, nil
	}

	env, err := models.NewCBOMEnvelope(scanID, project, b, time.Now().UTC(), "")
	if err != nil {
		return "", err
	}
	if env.Metadata == nil {
		env.Metadata = map[string]any{}
	}
	if len(cryptAssets) > 0 {
		env.Metadata["cryptographicAssets"] = cryptAssets
	}
	if tlsHandshake != nil {
		env.Metadata["tlsHandshake"] = tlsHandshake
	}
	if certChain != nil {
		env.Metadata["certificateChain"] = certChain
	}
	if err := c.store.StoreCBOM(ctx, env); err != nil {
		logging.Logger.Errorw("failed to store cbom", "error", err)
		return "", err
	}
	for _, v := range vulns {
		c.persistTLSVulnerabilities(ctx, scanID, v)
	}
	if scanID != uuid.Nil {
		if err := c.store.UpdateScanMetadata(ctx, scanID, map[string]any{"cbomObjectId": env.ID.String(), "cbomId": env.ID.String()}); err != nil {
			// the CBOM is stored: return its id with the error so the caller
			// records it and a retry does not create a duplicate CBOM
			return env.ID.String(), fmt.Errorf("record cbom id in scan metadata: %w", err)
		}
	}
	return env.ID.String(), nil
}

// persistTLSVulnerabilities stores vulnerabilities given as []map[string]any
// or []any.
func (c *CBOMEngine) persistTLSVulnerabilities(ctx context.Context, scanID uuid.UUID, vs any) {
	var list []map[string]any
	switch t := vs.(type) {
	case []map[string]any:
		list = t
	case []any:
		for _, vi := range t {
			if vm, ok := vi.(map[string]any); ok {
				list = append(list, vm)
			}
		}
	}
	for _, vm := range list {
		v := models.TLSVulnerability{ScanID: scanID, Detected: true, DiscoveredAt: time.Now().UTC()}
		v.Endpoint, _ = vm["endpoint"].(string)
		if p, ok := vm["port"].(int); ok {
			v.Port = p
		} else if pf, ok := vm["port"].(float64); ok {
			v.Port = int(pf)
		}
		v.CVE, _ = vm["cveId"].(string)
		v.Name, _ = vm["name"].(string)
		v.Severity, _ = vm["severity"].(string)
		v.Description, _ = vm["description"].(string)
		v.Remediation, _ = vm["remediation"].(string)
		if ev, ok := vm["evidence"].(map[string]any); ok {
			v.Evidence = ev
		}
		if err := c.store.CreateTLSVulnerability(ctx, v); err != nil {
			logging.Logger.Errorw("failed to persist tls vulnerability", "scanId", scanID.String(), "name", v.Name, "error", err)
		}
	}
}

// mergeOccurrences adds src's evidence occurrences to dst (deduplicated).
// appendJSONProp adds a CycloneDX property whose value is v encoded as JSON
// (property values must be strings). A value that cannot be encoded is skipped.
func appendJSONProp(props []map[string]any, name string, v any) []map[string]any {
	b, err := json.Marshal(v)
	if err != nil {
		return props
	}
	return append(props, map[string]any{"name": name, "value": string(b)})
}

func mergeOccurrences(dst, src map[string]any) {
	occ := func(m map[string]any) []any {
		ev, _ := m["evidence"].(map[string]any)
		o, _ := ev["occurrences"].([]any)
		return o
	}
	have := map[string]bool{}
	merged := occ(dst)
	for _, o := range merged {
		if om, ok := o.(map[string]any); ok {
			have[fmt.Sprint(om["location"])] = true
		}
	}
	for _, o := range occ(src) {
		if om, ok := o.(map[string]any); ok && !have[fmt.Sprint(om["location"])] {
			have[fmt.Sprint(om["location"])] = true
			merged = append(merged, o)
		}
	}
	dst["evidence"] = map[string]any{"occurrences": merged}
}

// toStrings accepts []string or []any holding strings.
func toStrings(v any) []string {
	switch t := v.(type) {
	case []string:
		return t
	case []any:
		out := make([]string, 0, len(t))
		for _, e := range t {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// toMaps accepts []map[string]any or []any holding maps.
func toMaps(v any) []map[string]any {
	switch t := v.(type) {
	case []map[string]any:
		return t
	case []any:
		out := make([]map[string]any, 0, len(t))
		for _, e := range t {
			if m, ok := e.(map[string]any); ok {
				out = append(out, m)
			}
		}
		return out
	}
	return nil
}

// endpointComponents maps one endpoint scan input (see ProcessEndpointScan)
// into CycloneDX 1.6 cryptographic-asset components and the legacy crypto
// assets (protocol, cipher-suite, key-exchange, certificate-signature) that
// are embedded in the CBOM extension and envelope metadata. bom-refs are
// deterministic per scan and component, so equal components of different
// endpoints share a bom-ref and can be merged.
func endpointComponents(scanID uuid.UUID, input map[string]any) ([]map[string]any, []models.CryptoAsset) {
	endpoint, _ := input["endpoint"].(string)

	var comps []map[string]any
	var assets []models.CryptoAsset
	seen := map[string]bool{}

	addComp := func(kind, name string, cp map[string]any) string {
		key := kind + "|" + name
		ref := uuid.NewV5(models.NamespaceUUID, fmt.Sprintf("%s|component|%s", scanID.String(), key)).String()
		if seen[key] {
			return ref
		}
		seen[key] = true
		comp := map[string]any{
			"type":             "cryptographic-asset",
			"name":             name,
			"bom-ref":          ref,
			"cryptoProperties": cp,
		}
		if endpoint != "" {
			comp["evidence"] = map[string]any{"occurrences": []any{map[string]any{"location": endpoint}}}
		}
		comps = append(comps, comp)
		return ref
	}
	addAsset := func(kind, name, assetType string, md map[string]any) {
		a := models.CryptoAsset{
			ID:         uuid.NewV5(models.NamespaceUUID, fmt.Sprintf("%s|%s|%s", scanID.String(), kind, name)),
			ScanID:     scanID,
			AssetType:  assetType,
			Name:       name,
			Confidence: 1.0,
			Metadata:   md,
		}
		if endpoint != "" {
			a.Evidence = []models.Evidence{{File: endpoint}}
		}
		assets = append(assets, a)
	}

	for _, p := range toStrings(input["protocols"]) {
		addAsset("protocol", p, "protocol", nil)
		addComp("protocol", p, map[string]any{
			"assetType":          "protocol",
			"protocolProperties": map[string]any{"type": "tls", "version": strings.TrimPrefix(strings.ToUpper(p), "TLS")},
		})
	}
	kxSeen := map[string]bool{}
	for _, cs := range toStrings(input["cipherSuites"]) {
		addAsset("cipher", cs, "cipher-suite", nil)
		addComp("cipher", cs, map[string]any{
			"assetType":          "protocol",
			"protocolProperties": map[string]any{"type": "tls", "cipherSuites": []any{map[string]any{"name": cs}}},
		})
		if kx := extractKeyExchangeFromCipher(cs); kx != "" && !kxSeen[kx] {
			kxSeen[kx] = true
			addAsset("kx", kx, "key-exchange", nil)
			addComp("algorithm", kx, endpointAlgorithmProps(kx, nil))
		}
	}
	for _, cert := range toMaps(input["certificates"]) {
		alg, _ := cert["algorithm"].(string)
		name := "certificate"
		if alg != "" {
			name = alg
			if ks, ok := cert["keySize"]; ok && ks != nil && fmt.Sprint(ks) != "0" {
				name = fmt.Sprintf("%s-%v", alg, ks)
			}
		}
		addAsset("cert", name, "certificate-signature", cert)
		if alg != "" {
			addComp("algorithm", name, endpointAlgorithmProps(alg, cert["keySize"]))
		}
		certProps := map[string]any{}
		if sig, ok := cert["signatureAlgorithm"].(string); ok && sig != "" {
			sigProps := endpointAlgorithmProps(sig, nil)
			sigProps["algorithmProperties"].(map[string]any)["primitive"] = "signature"
			certProps["signatureAlgorithmRef"] = addComp("algorithm", sig, sigProps)
		}
		if subj, ok := cert["subject"].(string); ok && subj != "" {
			certProps["subjectName"] = subj
		}
		if iss, ok := cert["issuer"].(string); ok && iss != "" {
			certProps["issuerName"] = iss
		}
		// distinguish certificates with the same subject by fingerprint (or issuer)
		certName := "certificate"
		if s, ok := certProps["subjectName"].(string); ok {
			certName = "certificate:" + s
		}
		if fp, _ := cert["fingerprint"].(string); fp != "" {
			certName += ":" + fp
		} else if iss, ok := certProps["issuerName"].(string); ok {
			certName += ":" + iss
		}
		addComp("certificate", certName, map[string]any{"assetType": "certificate", "certificateProperties": certProps})
	}
	return comps, assets
}

// endpointAlgorithmProps builds cryptoProperties for an algorithm component
// seen on a TLS endpoint (key exchange or certificate public key).
func endpointAlgorithmProps(name string, keySize any) map[string]any {
	l := strings.ToLower(name)
	props := map[string]any{}
	switch {
	case strings.HasPrefix(l, "rsa"):
		props["primitive"] = "pke"
		props["cryptoFunctions"] = []string{"keygen", "encrypt", "sign"}
	case strings.HasPrefix(l, "ecdhe"), strings.HasPrefix(l, "ecdh"), strings.HasPrefix(l, "dhe"), l == "dh":
		props["primitive"] = "key-agree"
		props["cryptoFunctions"] = []string{"keygen"}
	case strings.HasPrefix(l, "ecdsa"), strings.HasPrefix(l, "ec"):
		props["primitive"] = "signature"
		props["cryptoFunctions"] = []string{"sign"}
	case l == "psk":
		props["primitive"] = "other"
	default:
		props["primitive"] = "other"
	}
	if keySize != nil && fmt.Sprint(keySize) != "0" {
		props["parameterSetIdentifier"] = fmt.Sprint(keySize)
	}
	return map[string]any{"assetType": "algorithm", "algorithmProperties": props}
}

// shouldClassifyAsCrypto returns true when the given component name looks like
// an algorithm and we have at least one cryptographic asset discovered in the
// current scan. This avoids producing speculative cryptographic-asset
// components when there is no detector evidence.
func shouldClassifyAsCrypto(name string, cryptAssets []map[string]any) bool {
	if len(cryptAssets) == 0 {
		return false
	}
	lname := strings.ToLower(name)
	re := regexp.MustCompile(`(?i)^(sha|sha-?\d+|hmacsha|rsa|ecdsa|ed25519|aes|bls|dsa)`)
	return re.MatchString(lname)
}

// extractKeyExchangeFromCipher returns a heuristic key-exchange algorithm name derived from a cipher-suite string.
func extractKeyExchangeFromCipher(cipher string) string {
	up := strings.ToUpper(cipher)
	switch {
	case strings.Contains(up, "ECDHE"):
		return "ECDHE"
	case strings.Contains(up, "DHE") && !strings.Contains(up, "ECDHE"):
		return "DHE"
	case strings.Contains(up, "RSA") && !strings.Contains(up, "PSK"):
		return "RSA"
	case strings.Contains(up, "PSK"):
		return "PSK"
	case strings.Contains(up, "ECDH"):
		return "ECDH"
	case strings.Contains(up, "DH"):
		return "DH"
	default:
		return ""
	}
}

// computeQuantumReadiness was removed; logic consolidated into ProcessScan and related helpers.
