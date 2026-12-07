package quantum

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"strings"
	"sync"

	uuid "github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/logging"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
	"github.com/mirastacklabs-ai/mirasec/signatures"
	"gopkg.in/yaml.v3"
)

// Policy types — kept intentionally simple for MVP and loaded from YAML in future.
type Policy struct {
	Defaults struct {
		TransitionMode string   `json:"transitionMode" yaml:"transitionMode"`
		PolicyRefs     []string `json:"policyRefs" yaml:"policyRefs"`
	} `json:"defaults" yaml:"defaults"`
	Mappings []Mapping `json:"mappings" yaml:"mappings"`
}

type Mapping struct {
	Match struct {
		AssetType     string   `json:"assetType" yaml:"assetType"`
		NameEquals    string   `json:"nameEquals" yaml:"nameEquals"`
		AnyNamePrefix []string `json:"anyNamePrefix" yaml:"anyNamePrefix"`
	} `json:"match" yaml:"match"`
	Classify struct {
		Vulnerable               bool              `json:"vulnerable" yaml:"vulnerable"`
		Reason                   string            `json:"reason" yaml:"reason"`
		Priority                 string            `json:"priority" yaml:"priority"`
		RecommendedTarget        string            `json:"recommendedTarget" yaml:"recommendedTarget"`
		RecommendedTargetByUsage map[string]string `json:"recommendedTargetByUsage" yaml:"recommendedTargetByUsage"`
		TransitionMode           string            `json:"transitionMode" yaml:"transitionMode"`
		Notes                    string            `json:"notes" yaml:"notes"`
	} `json:"classify" yaml:"classify"`
}

type Classifier struct {
	policy Policy
	// Diagnostics map of unmatched asset keys (assetType|NAME) -> count
	mu        sync.Mutex
	Unmatched map[string]int
}

func NewClassifier(p Policy) *Classifier {
	return &Classifier{policy: p, Unmatched: make(map[string]int)}
}

func (c *Classifier) Classify(ctx context.Context, a models.CryptoAsset) models.QuantumFinding {
	nm := newNameMatcher(a.Name)
	nm.substr = strings.EqualFold(a.AssetType, "key")
	mappings := c.policy.Mappings
	if nm.isPQC {
		// PQC/hybrid assets are evaluated before every classical mapping. An
		// operator policy without a PQC mapping gets the built-in one, so
		// hybrids and ML-* are never reported as vulnerable.
		pm, ok := c.pqcMapping(a.AssetType)
		if !ok {
			pm = builtinPQCMapping()
		}
		mappings = []Mapping{pm}
		nm.forcePQC = true
	}
	for _, m := range mappings {
		if !nm.forcePQC && !matchAsset(m, a, nm) {
			continue
		}

		q := models.QuantumFinding{
			ID:              uuid.Must(uuid.NewV4()),
			ScanID:          a.ScanID,
			AssetID:         a.ID,
			Vulnerable:      m.Classify.Vulnerable,
			Reason:          m.Classify.Reason,
			Priority:        m.Classify.Priority,
			TransitionMode:  firstNonEmpty(m.Classify.TransitionMode, c.policy.Defaults.TransitionMode),
			Notes:           m.Classify.Notes,
			PolicyRefs:      c.policy.Defaults.PolicyRefs,
			DerivedMetadata: map[string]any{},
		}

		if m.Classify.RecommendedTarget != "" {
			q.RecommendedTarget = m.Classify.RecommendedTarget
		} else if t, ok := m.Classify.RecommendedTargetByUsage[a.Usage]; ok {
			q.RecommendedTarget = t
		}
		return q
	}

	// Default: no policy match / low priority
	c.mu.Lock()
	key := a.AssetType + "|" + strings.ToUpper(a.Name)
	c.Unmatched[key]++
	c.mu.Unlock()

	return models.QuantumFinding{
		ID:              uuid.Must(uuid.NewV4()),
		ScanID:          a.ScanID,
		AssetID:         a.ID,
		Vulnerable:      false,
		Reason:          "no_policy_match",
		Priority:        "P3",
		TransitionMode:  "not-applicable",
		Notes:           "No policy match; review manually or extend policy mappings.",
		PolicyRefs:      c.policy.Defaults.PolicyRefs,
		DerivedMetadata: map[string]any{},
	}
}

func matchAsset(m Mapping, a models.CryptoAsset, nm nameMatcher) bool {
	// AssetType check (if specified)
	if m.Match.AssetType != "" && !strings.EqualFold(m.Match.AssetType, a.AssetType) {
		return false
	}

	// Name equals check (case-insensitive)
	if m.Match.NameEquals != "" {
		if !strings.EqualFold(m.Match.NameEquals, a.Name) {
			return false
		}
	}

	if len(m.Match.AnyNamePrefix) > 0 {
		ok := false
		for _, p := range m.Match.AnyNamePrefix {
			if nm.matchesKey(p) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

// pqcMarkers are substrings (of the separator-stripped, uppercased name) that
// identify post-quantum or hybrid algorithms.
var pqcMarkers = []string{"MLKEM", "MLDSA", "SLHDSA", "KYBER", "DILITHIUM", "SPHINCS", "FALCON", "FNDSA", "HQC"}

// prefixStoplist holds tokens that must never prefix-match a policy key
// (ECB/EDE/ECHO would otherwise match "EC"/"ED", DHCP would match "DH").
var prefixStoplist = map[string]bool{"ECB": true, "EDE": true, "DHCP": true, "ECHO": true}

// nameMatcher is the single name-matching helper used for every name-keyed
// mapping: PQC detection, tokenization (including "WITH" splitting) and
// prefix matching of policy keys.
type nameMatcher struct {
	tokens   []string
	stripped string
	isPQC    bool
	forcePQC bool
	substr   bool // key-type assets: substring match on the stripped name
}

// shortKeys are policy keys short enough to be a prefix of unrelated words
// (ECLIPSE, DHCPV6, PKCS12, PSSH). A token matches one only when it equals the
// key, continues with a digit, or continues with a known algorithm suffix.
// PKCS1 takes no digit continuation (PKCS12 is a keystore format).
var shortKeys = map[string]struct {
	digit bool
	conts []string
}{
	"EC":    {true, []string{"DSA", "DH", "DHE", "IES", "C", "P", "K"}},
	"DH":    {true, []string{"E"}},
	"DSA":   {true, nil},
	"PSS":   {true, nil},
	"ED":    {true, []string{"DSA", "25519", "448"}},
	"PKCS1": {false, []string{"PADDING", "V15"}},
}

func shortKeyMatch(t, k string) bool {
	sk := shortKeys[k]
	if t == k {
		return true
	}
	if !strings.HasPrefix(t, k) {
		return false
	}
	rest := t[len(k):]
	if sk.digit && rest[0] >= '0' && rest[0] <= '9' {
		return true
	}
	for _, c := range sk.conts {
		if strings.HasPrefix(rest, c) {
			return true
		}
	}
	return false
}

func newNameMatcher(name string) nameMatcher {
	up := strings.ToUpper(name)
	nm := nameMatcher{stripped: normalizeKey(up)}
	for _, k := range pqcMarkers {
		if strings.Contains(nm.stripped, k) {
			nm.isPQC = true
			break
		}
	}
	runs := strings.FieldsFunc(up, func(r rune) bool {
		return (r < 'A' || r > 'Z') && (r < '0' || r > '9')
	})
	for _, r := range runs {
		nm.tokens = append(nm.tokens, r)
		// split on literal WITH between two alphanumeric runs
		rest := r
		off := 0
		for {
			i := strings.Index(rest, "WITH")
			if i < 0 {
				break
			}
			pos := off + i
			if pos > 0 && pos+4 < len(r) {
				nm.tokens = append(nm.tokens, r[:pos], r[pos+4:])
				// also keep splitting the tail for chained WITH
				tail := r[pos+4:]
				for j := strings.Index(tail, "WITH"); j > 0 && j+4 < len(tail); j = strings.Index(tail, "WITH") {
					nm.tokens = append(nm.tokens, tail[:j], tail[j+4:])
					tail = tail[j+4:]
				}
			}
			off += i + 4
			rest = r[off:]
		}
	}
	return nm
}

func (nm nameMatcher) matchesKey(key string) bool {
	k := normalizeKey(key)
	if k == "" {
		return false
	}
	_, short := shortKeys[k]
	if nm.substr && !short && strings.Contains(nm.stripped, k) {
		return true
	}
	for _, t := range nm.tokens {
		if prefixStoplist[t] {
			continue
		}
		if short {
			if shortKeyMatch(t, k) {
				return true
			}
		} else if strings.HasPrefix(t, k) {
			return true
		}
	}
	// Keys that carry separators (SHA256withRSA, RSASSA-PSS, X.509) also match
	// as a prefix of the whole separator-stripped name.
	if k != strings.ToUpper(key) && strings.HasPrefix(nm.stripped, k) {
		return true
	}
	return false
}

// pqcMapping returns the policy's post-quantum mapping (vulnerable=false,
// reason post_quantum), preferring one for the given asset type.
func (c *Classifier) pqcMapping(assetType string) (Mapping, bool) {
	var fallback *Mapping
	for i := range c.policy.Mappings {
		m := c.policy.Mappings[i]
		if m.Classify.Vulnerable || m.Classify.Reason != "post_quantum" {
			continue
		}
		if m.Match.AssetType == "" || strings.EqualFold(m.Match.AssetType, assetType) {
			return m, true
		}
		if fallback == nil {
			fallback = &m
		}
	}
	if fallback != nil {
		return *fallback, true
	}
	return Mapping{}, false
}

func isLetter(b byte) bool { return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') }
func isAlnum(b byte) bool  { return isLetter(b) || (b >= '0' && b <= '9') }

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// LoadDefaultPolicy returns the policy embedded in the binary
// (signatures/standards/quantum-policy.yaml), so the YAML is the single source
// of truth. If the embedded file cannot be parsed it falls back to a minimal
// built-in policy with the same classical and PQC keys.
func LoadDefaultPolicy() Policy {
	return loadDefaultFrom(signatures.FS, "standards/quantum-policy.yaml")
}

func loadDefaultFrom(fsys fs.FS, path string) Policy {
	p, err := LoadPolicyFromFS(fsys, path)
	if err == nil && len(p.Mappings) > 0 {
		return p
	}
	if err == nil {
		err = errors.New("no mappings")
	}
	logging.Logger.Warnw("quantum policy: embedded policy unusable, using built-in fallback", "path", path, "error", err)
	return fallbackPolicy()
}

func fallbackPolicy() Policy {
	var p Policy
	p.Defaults.TransitionMode = "hybrid"
	p.Defaults.PolicyRefs = []string{"NIST-FIPS-203", "NIST-FIPS-204", "NIST-FIPS-205"}

	vuln := func(keys ...string) Mapping {
		var m Mapping
		m.Match.AssetType = "algorithm"
		m.Match.AnyNamePrefix = keys
		m.Classify.Vulnerable = true
		m.Classify.Reason = "public_key_shor"
		m.Classify.Priority = "P0"
		m.Classify.RecommendedTargetByUsage = map[string]string{"key_exchange": "ML-KEM-768", "signature": "ML-DSA-65"}
		m.Classify.Notes = "Replace classical public-key crypto with PQC or hybrid modes."
		return m
	}
	// JOSE/JWT algorithm names: vulnerable, but P1 (the crypto call is in the JWT library)
	jose := vuln("RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES256K", "ES384", "ES512")
	jose.Classify.Priority = "P1"
	jose.Classify.RecommendedTargetByUsage = map[string]string{"signature": "ML-DSA-65"}
	rsa := vuln("RSA", "RSASSA", "RSAES", "PKCS1", "OAEP", "PSS", "SHA1withRSA", "SHA256withRSA", "SHA384withRSA", "SHA512withRSA")
	ecc := vuln("EC", "ECC", "ECDSA", "ECDH", "ECDHE", "ECIES", "EdDSA", "Ed25519", "Ed448", "XDH", "X25519", "X448", "SM2", "GOST3410", "GOST R 34.10", "GOST 34.10", "Elliptic", "secp", "prime256v1", "prime192v", "prime239v", "sect1", "sect2", "sect4", "sect5", "P-256", "P-384", "P-521", "curve25519", "brainpool")
	dh := vuln("DH", "DHE", "Diffie", "DiffieHellman", "DSA", "DSS", "ElGamal", "FFDHE")

	other := func(assetType string, keys ...string) Mapping {
		m := vuln(keys...)
		m.Match.AssetType = assetType
		m.Classify.RecommendedTargetByUsage = nil
		m.Classify.RecommendedTarget = "Replace classical public-key material with PQC-ready or hybrid equivalents"
		return m
	}
	proto := other("protocol", "TLS", "SSL")
	kex := func(name, prio, notes string) Mapping {
		m := other("protocol")
		m.Match.AnyNamePrefix = nil
		m.Match.NameEquals = name
		m.Classify.Priority = prio
		m.Classify.RecommendedTarget = "Configure hybrid key exchange (X25519MLKEM768) first in the group list"
		m.Classify.TransitionMode = "hybrid"
		m.Classify.Notes = notes
		return m
	}
	kexClassical := kex("TLS-KEX-CLASSICAL", "P0", "The TLS group list names only classical groups (no ML-KEM hybrid); key exchange is quantum-vulnerable.")
	kexConfigurable := kex("TLS-KEX-CONFIGURABLE", "P1", "The group list comes from configuration; make sure the deployed value starts with X25519MLKEM768.")
	kexDefault := kex("TLS-KEX-LIBRARY-DEFAULT", "P1", "TLS context created without a group list; key exchange depends on library defaults.")
	kexHybrid := kex("TLS-KEX-HYBRID-MLKEM", "P3", "PQC-ready: the TLS group list contains an ML-KEM hybrid group.")
	kexHybrid.Classify.Vulnerable = false
	kexHybrid.Classify.Reason = "post_quantum"
	kexHybrid.Classify.RecommendedTarget = ""
	kexHybrid.Classify.TransitionMode = "not-applicable"
	cert := other("certificate", "X.509", "X509", "CERT", "CERTIFICATE")
	key := other("key", "RSA", "EC", "ECDSA", "ED25519", "ED448", "PRIVATE KEY", "PUBLIC KEY")

	var sym Mapping
	sym.Match.AssetType = "algorithm"
	sym.Match.AnyNamePrefix = []string{"AES", "HMAC", "SHA", "HKDF"}
	sym.Classify.Reason = "symmetric_margin"
	sym.Classify.Priority = "P2"
	sym.Classify.RecommendedTargetByUsage = map[string]string{"encryption": "AES-256"}
	sym.Classify.Notes = "Typically margin adjustments; review key sizes and modes."

	pqc := builtinPQCMapping()

	p.Mappings = []Mapping{jose, rsa, ecc, dh, kexClassical, kexConfigurable, kexDefault, kexHybrid, proto, cert, key, sym, pqc}
	return p
}

// builtinPQCMapping is the post-quantum (not vulnerable) mapping used by the
// fallback policy and for operator policies that define none.
func builtinPQCMapping() Mapping {
	var pqc Mapping
	pqc.Match.AssetType = "algorithm"
	pqc.Match.AnyNamePrefix = []string{"ML-KEM", "ML-DSA", "SLH-DSA", "KYBER", "DILITHIUM", "SPHINCS", "FALCON", "FN-DSA", "HQC"}
	pqc.Classify.Reason = "post_quantum"
	pqc.Classify.Priority = "P3"
	pqc.Classify.TransitionMode = "not-applicable"
	pqc.Classify.Notes = "Asset already aligns with NIST PQC FIPS families (203/204/205)."
	return pqc
}

// LoadPolicyFromFile attempts to load a Policy from a YAML file at `path`.
// Returns an error if the file cannot be read or parsed.
func LoadPolicyFromFile(path string) (Policy, error) {
	var p Policy
	if path == "" {
		return p, os.ErrNotExist
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return p, err
	}
	if err := yaml.Unmarshal(b, &p); err != nil {
		return p, err
	}
	return p, nil
}

// LoadPolicyFromFS loads a Policy from a YAML file at path inside fsys.
func LoadPolicyFromFS(fsys fs.FS, path string) (Policy, error) {
	var p Policy
	b, err := fs.ReadFile(fsys, path)
	if err != nil {
		return p, err
	}
	if err := yaml.Unmarshal(b, &p); err != nil {
		return p, err
	}
	return p, nil
}

// LoadPolicyFromPaths tries each path in order and returns the first
// successfully parsed Policy. If none succeed, returns the built-in default.
func LoadPolicyFromPaths(paths []string) Policy {
	for _, p := range paths {
		if p == "" {
			continue
		}
		if pol, err := LoadPolicyFromFile(p); err == nil {
			return pol
		}
	}
	return LoadDefaultPolicy()
}

// normalizeKey uppercases s and strips all non-alphanumeric characters.
func normalizeKey(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' {
			c -= 32
		}
		if isAlnum(c) {
			b.WriteByte(c)
		}
	}
	return b.String()
}
