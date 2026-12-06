package endpoint

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/cache"
	"github.com/mirastacklabs-ai/mirasec/internal/logging"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

var (
	prometheusHTTPScans = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "endpoint_scans_total",
		Help: "Total number of HTTP endpoint scans executed",
	}, []string{"detector"})
	prometheusHTTPScanDuration = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "endpoint_scan_duration_seconds",
		Help:    "Duration of http endpoint scan runs in seconds",
		Buckets: prometheus.DefBuckets,
	}, []string{"detector"})
	prometheusHTTPVulnDetected = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "endpoint_vulnerabilities_detected_total",
		Help: "Total number of vulnerabilities detected by endpoint scanner",
	}, []string{"detector", "test", "severity"})
	prometheusHTTPProtocols = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "endpoint_protocols_detected_total",
		Help: "Number of protocols detected per endpoint",
	}, []string{"detector", "protocol"})
	prometheusHTTPErrors = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "endpoint_errors_total",
		Help: "Count of errors encountered during endpoint scans",
	}, []string{"detector", "type"})
)

// EndpointDetector implements scanner.Detector for HTTP/TLS endpoints
// Implements basic structure for phase 1

type EndpointDetector struct {
	store          store.Store
	cache          cache.CacheClient
	connPool       *TLSConnPool
	timeout        time.Duration
	maxRetries     int
	userAgent      string
	offensiveTests bool
	concurrency    int
	// revocationDial overrides the guarded dialer for CRL/OCSP fetches (tests only).
	revocationDial func(ctx context.Context, network, addr string) (net.Conn, error)
}

func (d *EndpointDetector) SetConnPool(p *TLSConnPool) {
	d.connPool = p
	SetDefaultConnPool(p)
}

func (d *EndpointDetector) SetCache(c cache.CacheClient) { d.cache = c }

func NewEndpointDetector(store store.Store) *EndpointDetector {
	return &EndpointDetector{
		store:       store,
		timeout:     30 * time.Second,
		maxRetries:  3,
		userAgent:   "mirasec-cbom-scanner/1.0",
		concurrency: 4, // conservative default
	}
}

// SetConcurrency sets the per-scan concurrency for parallel tasks such as cipher testing.
func (d *EndpointDetector) SetConcurrency(n int) {
	if n > 0 {
		d.concurrency = n
	}
}

// SetOffensiveTests toggles whether intrusive/offensive vulnerability checks are allowed.
func (d *EndpointDetector) SetOffensiveTests(enabled bool) { d.offensiveTests = enabled }

// httpGet is a small helper to perform an HTTPS GET with timeout and default headers.
// It deliberately skips TLS verification for protocol/feature detection tests only.
func (d *EndpointDetector) httpGet(ctx context.Context, url string, timeout time.Duration, serverName string) (*http.Response, error) {
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: serverName},
	}
	client := &http.Client{Timeout: timeout, Transport: tr}
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", d.userAgent)
	return client.Do(req)
}

// Add interface methods and scan logic in later phases
// versionSSL30 is the SSLv3 wire version (0x0300). crypto/tls deprecated its
// constant, but enumeration must still probe for SSLv3 servers.
const versionSSL30 uint16 = 0x0300

// Supported TLS protocol versions for enumeration
var SupportedProtocols = []struct {
	Name    string
	Version uint16
}{
	{"SSLv3", versionSSL30},
	{"TLS1.0", tls.VersionTLS10},
	{"TLS1.1", tls.VersionTLS11},
	{"TLS1.2", tls.VersionTLS12},
	{"TLS1.3", tls.VersionTLS13},
}

// ProtocolResult holds the result of a protocol test
type ProtocolResult struct {
	Name      string
	Supported bool
	Error     string
}

// EnumerateSupportedProtocols attempts to connect with each protocol version and returns support status
func (d *EndpointDetector) EnumerateSupportedProtocols(endpoint string, serverName string) []ProtocolResult {
	results := make([]ProtocolResult, 0, len(SupportedProtocols))
	for _, proto := range SupportedProtocols {
		cfg := &tls.Config{
			MinVersion:         proto.Version,
			MaxVersion:         proto.Version,
			ServerName:         serverName,
			InsecureSkipVerify: true,
		}
		// Set appropriate cipher suites for each protocol version
		switch proto.Version {
		case tls.VersionTLS13:
			cfg.CipherSuites = []uint16{tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384, tls.TLS_CHACHA20_POLY1305_SHA256}
		case tls.VersionTLS12, tls.VersionTLS11, tls.VersionTLS10:
			cfg.CipherSuites = []uint16{
				tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_RSA_WITH_AES_128_CBC_SHA,
				tls.TLS_RSA_WITH_AES_256_CBC_SHA,
			}
		}

		res, err := PerformTLSHandshake(context.Background(), endpoint, cfg, d.timeout)
		if err != nil {
			results = append(results, ProtocolResult{proto.Name, false, err.Error()})
			continue
		}
		if res.Conn != nil {
			_ = res.Conn.Close()
		}
		results = append(results, ProtocolResult{proto.Name, true, ""})
	}
	return results
}

// StoreProtocolResults persists protocol detection results as CryptoAsset objects
func (d *EndpointDetector) StoreProtocolResults(ctx context.Context, scanID uuid.UUID, endpoint string, results []ProtocolResult) error {
	for _, r := range results {
		asset := models.CryptoAsset{
			ID:           uuid.NewV5(models.NamespaceUUID, fmt.Sprintf("endpoint-protocol:%s:%s:%s", scanID.String(), endpoint, r.Name)),
			ScanID:       scanID,
			AssetType:    "tls-protocol",
			Name:         r.Name,
			Usage:        "protocol",
			Evidence:     []models.Evidence{{File: endpoint}},
			Metadata:     map[string]any{"supported": r.Supported},
			Confidence:   1.0,
			DiscoveredAt: time.Now(),
		}
		if r.Error != "" {
			asset.Metadata["error"] = r.Error
			asset.Confidence = 0.5
		}
		if err := d.store.CreateCryptoAsset(ctx, asset); err != nil {
			return fmt.Errorf("failed to create crypto asset for %s: %w", r.Name, err)
		}
	}
	return nil
}

// EnumerateAndStoreCiphers detects supported ciphers and persists them as CryptoAsset objects
func (d *EndpointDetector) EnumerateAndStoreCiphers(ctx context.Context, scanID uuid.UUID, endpoint string, protocol uint16, timeout time.Duration, serverName string) ([]CipherSuiteMeta, error) {
	// Collect candidate ciphers applicable to protocol
	candidates := []uint16{}
	for _, m := range ListCipherSuites() {
		if m.MinVersion <= protocol && m.MaxVersion >= protocol {
			candidates = append(candidates, m.ID)
		}
	}

	// Build tasks for parallel testing
	tasks := make([]Task, 0, len(candidates))
	for _, id := range candidates {
		cid := id
		tasks = append(tasks, func(ctx context.Context) (any, error) {
			ok, detail := TestCipherFunc(endpoint, protocol, cid, timeout, serverName)
			return map[string]any{"id": cid, "ok": ok, "detail": detail}, nil
		})
	}

	results := RunTasks(ctx, d.concurrency, tasks)

	supported := []CipherSuiteMeta{}
	for _, r := range results {
		if r.Err != nil {
			// treat as non-supported; ignore error for now
			continue
		}
		resMap, _ := r.Value.(map[string]any)
		ok, _ := resMap["ok"].(bool)
		if !ok {
			continue
		}
		// extract id robustly
		var idf uint16
		switch v := resMap["id"].(type) {
		case uint16:
			idf = v
		case int:
			idf = uint16(v)
		case float64:
			idf = uint16(v)
		default:
			continue
		}
		if met, exists := GetCipherSuiteMeta(idf); exists {
			supported = append(supported, met)
		}
	}
	// Determine server preferred cipher if any supported
	if len(supported) > 0 {
		ids := make([]uint16, 0, len(supported))
		for _, s := range supported {
			ids = append(ids, s.ID)
		}
		neg, _, err := DeterminePFSPreference(endpoint, protocol, ids, timeout, serverName)
		if err == nil {
			// annotate metadata on preferred cipher
			for i := range supported {
				if supported[i].ID == neg {
					supported[i].Metadata = map[string]any{"preferred": true, "pfs": supported[i].PFS}
				} else {
					supported[i].Metadata = map[string]any{"preferred": false, "pfs": supported[i].PFS}
				}
			}
		}
		// Mark non-PFS ciphers as quantum_vulnerable if they are supported
		for i := range supported {
			if !supported[i].PFS {
				if supported[i].Metadata == nil {
					supported[i].Metadata = map[string]any{}
				}
				supported[i].Metadata["quantum_vulnerable"] = true
			}
		}
	}
	// Persist supported ciphers as CryptoAsset
	for _, s := range supported {
		// Store the full cipher suite
		asset := models.CryptoAsset{
			ID:           uuid.NewV5(models.NamespaceUUID, fmt.Sprintf("endpoint-cipher:%s:%s:0x%x", scanID.String(), endpoint, s.ID)),
			ScanID:       scanID,
			AssetType:    "cipher-suite",
			Name:         s.Name,
			Usage:        "key_exchange",
			Evidence:     []models.Evidence{{File: endpoint}},
			Metadata:     s.Metadata,
			Confidence:   1.0,
			DiscoveredAt: time.Now(),
		}
		if err := d.store.CreateCryptoAsset(ctx, asset); err != nil {
			return nil, fmt.Errorf("failed to persist cipher asset %s: %w", s.Name, err)
		}

		// Decompose cipher suite into components and analyze each for quantum safety
		comp := ParseCipherSuite(s.Name)

		// Create crypto asset for encryption algorithm
		if comp.Encryption != "" {
			encSafe, encReason := IsQuantumSafeEncryption(comp.Encryption)
			encAsset := models.CryptoAsset{
				ID:        uuid.NewV5(models.NamespaceUUID, fmt.Sprintf("endpoint-enc:%s:%s:%s:%s", scanID.String(), endpoint, s.Name, comp.Encryption)),
				ScanID:    scanID,
				AssetType: "algorithm",
				Name:      comp.Encryption,
				Usage:     "encryption",
				Evidence:  []models.Evidence{{File: endpoint}},
				Metadata: map[string]any{
					"cipher_suite":   s.Name,
					"quantum_safe":   encSafe,
					"quantum_reason": encReason,
					"component_type": "encryption",
					"is_aead":        comp.IsAEAD,
				},
				Confidence:   1.0,
				DiscoveredAt: time.Now(),
			}
			_ = d.store.CreateCryptoAsset(ctx, encAsset) // best-effort
		}

		// Create crypto asset for hash algorithm
		if comp.Hash != "" {
			hashSafe, hashReason := IsQuantumSafeHash(comp.Hash)
			hashAsset := models.CryptoAsset{
				ID:        uuid.NewV5(models.NamespaceUUID, fmt.Sprintf("endpoint-hash:%s:%s:%s:%s", scanID.String(), endpoint, s.Name, comp.Hash)),
				ScanID:    scanID,
				AssetType: "algorithm",
				Name:      comp.Hash,
				Usage:     "hash",
				Evidence:  []models.Evidence{{File: endpoint}},
				Metadata: map[string]any{
					"cipher_suite":   s.Name,
					"quantum_safe":   hashSafe,
					"quantum_reason": hashReason,
					"component_type": "hash",
				},
				Confidence:   1.0,
				DiscoveredAt: time.Now(),
			}
			_ = d.store.CreateCryptoAsset(ctx, hashAsset) // best-effort
		}

		// Create crypto asset for key exchange algorithm
		if comp.KeyExchange != "" {
			kexSafe, kexReason := IsQuantumSafeKeyExchange(comp.KeyExchange)
			kexAsset := models.CryptoAsset{
				ID:        uuid.NewV5(models.NamespaceUUID, fmt.Sprintf("endpoint-kex:%s:%s:%s:%s", scanID.String(), endpoint, s.Name, comp.KeyExchange)),
				ScanID:    scanID,
				AssetType: "algorithm",
				Name:      comp.KeyExchange,
				Usage:     "key_exchange",
				Evidence:  []models.Evidence{{File: endpoint}},
				Metadata: map[string]any{
					"cipher_suite":   s.Name,
					"quantum_safe":   kexSafe,
					"quantum_reason": kexReason,
					"component_type": "key_exchange",
				},
				Confidence:   1.0,
				DiscoveredAt: time.Now(),
			}
			_ = d.store.CreateCryptoAsset(ctx, kexAsset) // best-effort
		}

		// Create crypto asset for authentication algorithm
		if comp.Authentication != "" && comp.Authentication != comp.KeyExchange {
			authSafe, authReason := IsQuantumSafeAuthentication(comp.Authentication)
			authAsset := models.CryptoAsset{
				ID:        uuid.NewV5(models.NamespaceUUID, fmt.Sprintf("endpoint-auth:%s:%s:%s:%s", scanID.String(), endpoint, s.Name, comp.Authentication)),
				ScanID:    scanID,
				AssetType: "algorithm",
				Name:      comp.Authentication,
				Usage:     "signature",
				Evidence:  []models.Evidence{{File: endpoint}},
				Metadata: map[string]any{
					"cipher_suite":   s.Name,
					"quantum_safe":   authSafe,
					"quantum_reason": authReason,
					"component_type": "authentication",
				},
				Confidence:   1.0,
				DiscoveredAt: time.Now(),
			}
			_ = d.store.CreateCryptoAsset(ctx, authAsset) // best-effort
		}
	}
	return supported, nil
}

// package-level hook to allow tests to observe which per-IP target is scanned
var lookupIP = net.LookupIP
var scanTargetHook func(scanID uuid.UUID, target string)

// RunEndpointScan runs a scan for an endpoint, consulting the cache when available.
// If the endpoint host resolves to multiple IP addresses, the detector will run
// the core scan against each IP:port (ensuring multiple IPs behind a hostname are tested).
func (d *EndpointDetector) RunEndpointScan(ctx context.Context, scanID uuid.UUID, endpoint string) error {
	// metrics: start timer and increment scans counter
	prometheusHTTPScans.WithLabelValues("endpoint").Inc()
	timer := prometheus.NewTimer(prometheusHTTPScanDuration.WithLabelValues("endpoint"))
	defer timer.ObserveDuration()

	// Normalize endpoint to canonical host:port
	normalized, err := NormalizeEndpoint(endpoint)
	if err != nil {
		prometheusHTTPErrors.WithLabelValues("endpoint", "normalize_error").Inc()
		return fmt.Errorf("invalid endpoint: %w", err)
	}

	// For single-target (normal) behaviour, consult cache first and return cached results when present
	if d.cache != nil {
		if entry, ok, _ := d.cache.GetEndpointScan(ctx, normalized); ok {
			// Persist cached protocol assets
			rp := make([]ProtocolResult, 0, len(entry.Protocols))
			for _, p := range entry.Protocols {
				rp = append(rp, ProtocolResult{Name: p, Supported: true})
				// record protocol metrics for cached entries
				prometheusHTTPProtocols.WithLabelValues("endpoint", p).Inc()
			}
			if err := d.StoreProtocolResults(ctx, scanID, normalized, rp); err != nil {
				prometheusHTTPErrors.WithLabelValues("endpoint", "store_protocol_error").Inc()
				return fmt.Errorf("store protocol results (cached): %w", err)
			}
			// Persist cached cipher suites
			for _, c := range entry.CipherSuites {
				asset := models.CryptoAsset{
					ID:           uuid.NewV5(models.NamespaceUUID, fmt.Sprintf("endpoint-cipher:%s:%s:%s", scanID.String(), normalized, c)),
					ScanID:       scanID,
					AssetType:    "cipher-suite",
					Name:         c,
					Usage:        "key_exchange",
					Evidence:     []models.Evidence{{File: normalized}},
					Metadata:     map[string]any{},
					Confidence:   1.0,
					DiscoveredAt: time.Now(),
				}
				if err := d.store.CreateCryptoAsset(ctx, asset); err != nil {
					prometheusHTTPErrors.WithLabelValues("endpoint", "store_cipher_error").Inc()
					return fmt.Errorf("persist cached cipher %s: %w", c, err)
				}
			}
			// Persist cached certificates
			for i, m := range entry.Certificates {
				asset := models.CryptoAsset{
					ID:           uuid.NewV5(models.NamespaceUUID, fmt.Sprintf("endpoint-cert:%s:%s:%d", scanID.String(), normalized, i)),
					ScanID:       scanID,
					AssetType:    "certificate-signature",
					Name:         fmt.Sprintf("cached-cert-%d", i),
					Usage:        "signature",
					Evidence:     []models.Evidence{{File: normalized}},
					Metadata:     m,
					Confidence:   1.0,
					DiscoveredAt: time.Now(),
				}
				if err := d.store.CreateCryptoAsset(ctx, asset); err != nil {
					prometheusHTTPErrors.WithLabelValues("endpoint", "store_cert_error").Inc()
					return fmt.Errorf("persist cached cert: %w", err)
				}
			}
			return nil
		}
	}

	// If the host resolves to multiple IPs, perform the core scan against each IP:port
	host, port, perr := ParseHostPort(normalized)
	if perr == nil {
		// only attempt DNS lookup for non-IP hosts
		if net.ParseIP(host) == nil {
			ips, lerr := lookupIP(host)
			if lerr == nil && len(ips) > 1 {
				var aggErr error
				var scanErr error
				for _, ip := range ips {
					target := fmt.Sprintf("%s:%d", ip.String(), port)
					if scanTargetHook != nil {
						scanTargetHook(scanID, target)
					}
					scanErr = d.runSingleTargetScan(ctx, scanID, target, host)
					if scanErr != nil {
						logging.Logger.Warnw("scan target failed", "scanId", scanID.String(), "target", target, "error", scanErr)
						aggErr = scanErr
					}
				}
				return aggErr
			}
		}
	}

	// Cache miss or cache not configured: perform full scan for the single normalized endpoint
	// determine serverName (SNI) for single-target scan
	host, _, _ = ParseHostPort(normalized)
	serverName := ""
	if net.ParseIP(host) == nil {
		serverName = host
	}
	return d.runSingleTargetScan(ctx, scanID, normalized, serverName)
}

// runSingleTargetScan performs the core scanning steps against a specific target (ip:port or host:port)
func (d *EndpointDetector) runSingleTargetScan(ctx context.Context, scanID uuid.UUID, target string, serverName string) error {
	// perform protocol enumeration
	protocols := d.EnumerateSupportedProtocols(target, serverName)
	// record protocol metrics
	for _, p := range protocols {
		if p.Supported {
			prometheusHTTPProtocols.WithLabelValues("endpoint", p.Name).Inc()
		}
	}
	// Persist protocol results only when store is configured
	if d.store != nil {
		if err := d.StoreProtocolResults(ctx, scanID, target, protocols); err != nil {
			prometheusHTTPErrors.WithLabelValues("endpoint", "store_protocol_error").Inc()
			return fmt.Errorf("store protocol results: %w", err)
		}
	}

	// Collect cipher suite names for caching (and persist only when store is configured)
	cipherNames := []string{}
	if d.store != nil {
		for _, p := range protocols {
			if !p.Supported {
				continue
			}
			supported, err := d.EnumerateAndStoreCiphers(ctx, scanID, target, tlsVersionFromName(p.Name), d.timeout, serverName)
			if err != nil {
				// do not fail entire scan on cipher enumeration errors; continue
				continue
			}
			for _, s := range supported {
				cipherNames = append(cipherNames, s.Name)
			}
		}
	}

	// Extract certificate chain and persist (best-effort, but skip when no store to avoid network during unit tests)
	var ca *CertificateAnalysis
	if d.store != nil {
		var cerr error
		ca, cerr = d.ExtractCertificateChain(target, serverName)
		if cerr != nil {
			prometheusHTTPErrors.WithLabelValues("endpoint", "cert_extract_error").Inc()
			// Log but don't fail the scan - certificate extraction is optional
		} else {
			if err := d.StoreCertificateAsset(ctx, scanID, target, ca); err != nil {
				prometheusHTTPErrors.WithLabelValues("endpoint", "cert_store_error").Inc()
				// Log but don't fail the scan
			}
		}
	}

	// Run vulnerability tests on the most secure supported protocol
	var highestProtocol uint16
	for _, p := range protocols {
		if p.Supported {
			pv := tlsVersionFromName(p.Name)
			if pv > highestProtocol {
				highestProtocol = pv
			}
		}
	}
	if highestProtocol > 0 {
		// Parse endpoint to extract host and port
		_, port, parseErr := ParseHostPort(target)
		if parseErr == nil {
			if d.store != nil {
				_, vulnErr := RunRegisteredVulnerabilities(ctx, d, scanID, target, port, highestProtocol, d.timeout, serverName)
				if vulnErr != nil {
					prometheusHTTPErrors.WithLabelValues("endpoint", "vulnerability_run_error").Inc()
					// Log but don't fail the scan - vulnerability tests are optional
				}
			}
		}
	}

	// Populate cache entry for this target when cache client available
	if d.cache != nil {
		payload := cache.EndpointScan{Endpoint: target, GeneratedAt: time.Now().UTC()}
		for _, p := range protocols {
			if p.Supported {
				payload.Protocols = append(payload.Protocols, p.Name)
			}
		}
		payload.CipherSuites = cipherNames
		if ca != nil && ca.Leaf != nil {
			m := map[string]any{"algorithm": ca.Leaf.SignatureAlgorithm.String(), "keySize": 0, "subject": ca.Leaf.Subject.String()}
			payload.Certificates = append(payload.Certificates, m)
		}
		_ = d.cache.SetEndpointScan(ctx, target, payload)
	}

	return nil
}

// tlsVersionFromName returns uint16 tls.Version* for known names
func tlsVersionFromName(name string) uint16 {
	switch name {
	case "TLS1.2":
		return tls.VersionTLS12
	case "TLS1.3":
		return tls.VersionTLS13
	case "TLS1.1":
		return tls.VersionTLS11
	case "TLS1.0":
		return tls.VersionTLS10
	case "SSLv3":
		return versionSSL30
	default:
		return tls.VersionTLS12
	}
}
