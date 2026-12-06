package quantum

import (
	"context"
	"io/fs"
	"os"
	"strings"
	"sync"

	uuid "github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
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
	for _, m := range c.policy.Mappings {
		if !matchAsset(m, a) {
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

func matchAsset(m Mapping, a models.CryptoAsset) bool {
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

	// AnyNamePrefix: case-insensitive token-boundary match
	if len(m.Match.AnyNamePrefix) > 0 {
		ok := false
		an := strings.ToUpper(a.Name)
		for _, p := range m.Match.AnyNamePrefix {
			pu := strings.ToUpper(p)
			if containsToken(an, pu) {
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

// containsToken reports whether key occurs in name at the start or after a
// non-alphanumeric separator, and is followed by the end or a non-letter. This
// keeps "EC" matching "EC-P256" but not "SECRET" or "SECURERANDOM".
func containsToken(name, key string) bool {
	if key == "" {
		return false
	}
	for from := 0; from <= len(name)-len(key); {
		i := strings.Index(name[from:], key)
		if i < 0 {
			return false
		}
		i += from
		end := i + len(key)
		startOK := i == 0 || !isAlnum(name[i-1])
		endOK := end == len(name) || !isLetter(name[end])
		if startOK && endOK {
			return true
		}
		from = i + 1
	}
	return false
}

func isLetter(b byte) bool { return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') }
func isAlnum(b byte) bool  { return isLetter(b) || (b >= '0' && b <= '9') }

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// LoadPolicy convenience initializer for MVP — returns a default policy if none provided.
func LoadDefaultPolicy() Policy {
	var p Policy
	p.Defaults.TransitionMode = "hybrid"
	p.Defaults.PolicyRefs = []string{"NIST-FIPS-203", "NIST-FIPS-204", "NIST-FIPS-205"}
	// Example mapping for RSA/ECDSA families
	var m1 Mapping
	m1.Match.AssetType = "algorithm"
	m1.Match.AnyNamePrefix = []string{"RSA", "EC", "ECC", "ECDSA", "DSA", "Ed", "DH", "ECDH", "SHA1withRSA", "SHA256withRSA", "SHA384withRSA", "SHA512withRSA"}
	m1.Classify.Vulnerable = true
	m1.Classify.Reason = "public_key_shor"
	m1.Classify.Priority = "P0"
	m1.Classify.RecommendedTargetByUsage = map[string]string{"key_exchange": "KYBER", "signature": "DILITHIUM"}
	m1.Classify.Notes = "Replace classical public-key crypto with PQC or hybrid modes."

	var m2 Mapping
	m2.Match.AssetType = "algorithm"
	m2.Match.AnyNamePrefix = []string{"AES", "HMAC", "SHA", "HKDF"}
	m2.Classify.Vulnerable = false
	m2.Classify.Reason = "symmetric_margin"
	m2.Classify.Priority = "P2"
	m2.Classify.RecommendedTargetByUsage = map[string]string{"encryption": "AES-256"}
	m2.Classify.Notes = "Typically margin adjustments; review key sizes and modes."

	p.Mappings = []Mapping{m1, m2}
	return p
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
