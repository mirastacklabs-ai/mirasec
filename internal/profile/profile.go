// Package profile holds the jurisdiction deadline profiles: the dates that
// government instruments set for the PQC migration, with their sources.
// Dates are as stated by each instrument (see docs/deadlines.md); nothing
// here is legal advice.
package profile

import (
	_ "embed"
	"fmt"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

//go:embed profiles.yaml
var raw []byte

// Milestone is one dated statement of an instrument, with its exact quote.
type Milestone struct {
	ID        string `yaml:"id" json:"id"`
	Label     string `yaml:"label" json:"label"`
	Date      string `yaml:"date" json:"date"`
	Category  string `yaml:"category" json:"category"` // key-establishment | signatures | all-public-key | info
	Quote     string `yaml:"quote" json:"quote"`
	Source    string `yaml:"source" json:"source"`
	Retrieved string `yaml:"retrieved" json:"retrieved"`
}

// Profile is one instrument. Deadline maps each finding category to the id of
// the milestone whose date applies to it.
type Profile struct {
	ID           string `yaml:"id" json:"id"`
	Name         string `yaml:"name" json:"name"`
	Jurisdiction string `yaml:"jurisdiction" json:"jurisdiction"`
	Instrument   string `yaml:"instrument" json:"instrument"`
	Scope        string `yaml:"scope" json:"scope"`
	Deadline     struct {
		KeyEstablishment string `yaml:"key-establishment" json:"keyEstablishment"`
		Signatures       string `yaml:"signatures" json:"signatures"`
		Unknown          string `yaml:"unknown" json:"unknown"` // use not known: the earlier of the two
	} `yaml:"deadline" json:"deadline"`
	Milestones []Milestone `yaml:"milestones" json:"milestones"`
}

var profiles = mustLoad()

func mustLoad() map[string]Profile {
	var doc struct {
		Profiles []Profile `yaml:"profiles"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		panic("profile: bad profiles.yaml: " + err.Error())
	}
	m := make(map[string]Profile, len(doc.Profiles))
	for _, p := range doc.Profiles {
		m[p.ID] = p
	}
	return m
}

// IDs returns the profile ids, sorted.
func IDs() []string {
	ids := make([]string, 0, len(profiles))
	for id := range profiles {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// Get returns the profile with the given id. The error lists the valid ids.
func Get(id string) (Profile, error) {
	if p, ok := profiles[id]; ok {
		return p, nil
	}
	return Profile{}, fmt.Errorf("unknown profile %q (valid: %s)", id, strings.Join(IDs(), ", "))
}

// Subject is what DeadlineFor needs from a finding: the classifier's reason
// and the asset's name and usage (signature, key_exchange, encryption, ...).
type Subject struct {
	Asset  string
	Usage  string
	Reason string
}

// Categories of a finding.
const (
	KeyEstablishment = "key-establishment"
	Signatures       = "signatures"
	Unknown          = "unknown"
)

// shorReason is the classifier reason for quantum-vulnerable public-key crypto.
const shorReason = "public_key_shor"

// Category reports which use of public-key cryptography a finding is. The
// algorithm name decides when it names one use (ECDSA, ECDH); otherwise the
// asset's usage does; otherwise the use is unknown.
func Category(s Subject) string {
	name := strings.ToUpper(strings.NewReplacer("-", "", "_", "", " ", "", "/", "").Replace(s.Asset))
	for _, m := range []string{"ECDSA", "EDDSA", "ED25519", "ED448", "DSA", "DSS", "RSASSA", "PSS", "WITHRSA"} {
		if strings.Contains(name, m) {
			return Signatures
		}
	}
	for _, m := range []string{"ECDH", "XDH", "X25519", "X448", "DIFFIE", "MQV", "ECIES", "ELGAMAL", "OAEP", "RSAES", "PKCS1PADDING", "DHE"} {
		if strings.Contains(name, m) {
			return KeyEstablishment
		}
	}
	if name == "DH" || strings.HasPrefix(name, "DH") && !strings.HasPrefix(name, "DHCP") {
		return KeyEstablishment
	}
	switch strings.ToLower(s.Usage) {
	case "key_exchange", "encryption":
		return KeyEstablishment
	case "signature":
		return Signatures
	}
	return Unknown
}

// DeadlineFor returns the deadline this profile sets for a finding and the
// instrument it comes from. Only quantum-vulnerable public-key findings (the
// classifier's Shor class) get one; symmetric, hash and post-quantum findings
// return ok=false.
func (p Profile) DeadlineFor(s Subject) (deadline, instrument string, ok bool) {
	if s.Reason != shorReason {
		return "", "", false
	}
	ref := p.Deadline.Unknown
	switch Category(s) {
	case KeyEstablishment:
		ref = p.Deadline.KeyEstablishment
	case Signatures:
		ref = p.Deadline.Signatures
	}
	for _, m := range p.Milestones {
		if m.ID == ref {
			return m.Date, p.Instrument, true
		}
	}
	return "", "", false
}
