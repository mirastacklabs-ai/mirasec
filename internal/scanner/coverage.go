package scanner

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/mirastacklabs-ai/mirasec/internal/store"
)

// Coverage values.
const (
	CoverageComplete   = "complete"
	CoverageIncomplete = "incomplete"
	StatusCovered      = "covered"
	StatusNotCovered   = "not-covered"
	// PublicKeyTag marks a signature pack that detects public-key cryptography.
	PublicKeyTag = "public-key"
)

// LanguageCoverage says whether a language has public-key rules and how much
// crypto-relevant code the scan saw in it.
type LanguageCoverage struct {
	Language            string   `json:"language"`
	Files               int      `json:"files"`               // walked files of this language, all scopes
	CryptoRelevantFiles int      `json:"cryptoRelevantFiles"` // main+vendored files matching the probe
	PublicKeyRules      bool     `json:"publicKeyRules"`
	RulePacks           []string `json:"rulePacks,omitempty"` // "signatureId@version", sorted
	Status              string   `json:"status"`              // covered | not-covered
}

// Coverage tells what a scan could and could not look at. A scan with
// Overall "incomplete" must never be reported as clean.
type Coverage struct {
	Overall   string             `json:"overall"`           // complete | incomplete
	Reasons   []string           `json:"reasons,omitempty"` // e.g. "ruby: 14 crypto-relevant files, no public-key rules"
	Languages []LanguageCoverage `json:"languages"`         // source languages only, sorted by name
}

// Incomplete reports whether the coverage is anything but complete: an
// unknown or empty value never counts as a clean bill of health.
func (c Coverage) Incomplete() bool { return c.Overall != CoverageComplete }

// NotRecorded is the coverage of a source scan that stored none.
func NotRecorded() Coverage {
	return Coverage{Overall: CoverageIncomplete, Reasons: []string{"coverage not recorded"}, Languages: []LanguageCoverage{}}
}

// nonSourceLanguages are data and markup languages: they never need rules.
// Shell scripts left this list in v0.1.5, when the openssl CLI pack arrived (it supersedes ruling R11).
var nonSourceLanguages = map[string]bool{"": true, "json": true, "yaml": true, "toml": true, "xml": true, "generic": true}

// IsSourceLanguage reports whether lang counts for coverage.
func IsSourceLanguage(lang string) bool { return !nonSourceLanguages[strings.ToLower(lang)] }

// coverageProbe flags a file as crypto-relevant (frozen, plan D.5).
var coverageProbe = regexp.MustCompile(`(?i)\b(openssl|libcrypto|boringssl|rsa|ecdsa|ecdh|ed25519|x25519|dsa|diffie|elgamal|x509|pkcs\d*|secp\d+[rk]1|prime256v1|private_?key|public_?key|keypair|ssl_ctx|sslcontext|tls|crypto)\b`)

// langCount is the raw per-language tally of a walk.
type langCount struct{ files, relevant int }

// coverageCounter tallies files per language; safe for concurrent use.
type coverageCounter struct {
	mu sync.Mutex
	by map[string]*langCount
}

func newCoverageCounter() *coverageCounter { return &coverageCounter{by: map[string]*langCount{}} }

// add records one walked file. content may be empty (unreadable file).
// Only main and vendored files count as crypto-relevant (ruling R11).
func (c *coverageCounter) add(lang, scope, content string) {
	if !IsSourceLanguage(lang) {
		return
	}
	relevant := false
	if scope != ScopeTest && content != "" {
		relevant = coverageProbe.MatchString(content)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	lc := c.by[lang]
	if lc == nil {
		lc = &langCount{}
		c.by[lang] = lc
	}
	lc.files++
	if relevant {
		lc.relevant++
	}
}

// buildCoverage combines the tallies with the loaded signatures. dropped is
// the number of matches left out at the scan caps.
func buildCoverage(counts map[string]*langCount, sigs []store.Signature, dropped int) Coverage {
	langs := make([]string, 0, len(counts))
	for l := range counts {
		langs = append(langs, l)
	}
	sort.Strings(langs)
	cov := Coverage{Overall: CoverageComplete, Languages: []LanguageCoverage{}}
	for _, l := range langs {
		n := counts[l]
		var packs []string
		for _, s := range sigs {
			if hasTag(s.Tags, PublicKeyTag) && languageCompatible(s.Language, l) {
				packs = append(packs, s.ID+"@"+s.Version)
			}
		}
		sort.Strings(packs)
		lc := LanguageCoverage{Language: l, Files: n.files, CryptoRelevantFiles: n.relevant,
			PublicKeyRules: len(packs) > 0, RulePacks: packs, Status: StatusNotCovered}
		if lc.PublicKeyRules {
			lc.Status = StatusCovered
		}
		if lc.Status == StatusNotCovered && n.relevant > 0 {
			cov.Overall = CoverageIncomplete
			cov.Reasons = append(cov.Reasons, fmt.Sprintf("%s: %d crypto-relevant files, no public-key rules", l, n.relevant))
		}
		cov.Languages = append(cov.Languages, lc)
	}
	if dropped > 0 {
		cov.Overall = CoverageIncomplete
		cov.Reasons = append(cov.Reasons, fmt.Sprintf("%d matches dropped at the scan caps", dropped))
	}
	return cov
}

func hasTag(tags []string, want string) bool {
	for _, t := range tags {
		if strings.EqualFold(strings.TrimSpace(t), want) {
			return true
		}
	}
	return false
}

// Result values, one vocabulary for the CLI, MCP, CBOM and SARIF.
const (
	ResultVulnerable   = "vulnerable"
	ResultIncomplete   = "incomplete"
	ResultNoVulnerable = "no-vulnerable-findings"
)

// Result is the scan result: vulnerable when there is at least one vulnerable
// finding in any scope, else incomplete when coverage is incomplete, else
// no-vulnerable-findings. A nil coverage (endpoint scans) counts as complete.
func Result(vulnerable int, cov *Coverage) string {
	switch {
	case vulnerable > 0:
		return ResultVulnerable
	case cov != nil && cov.Incomplete():
		return ResultIncomplete
	}
	return ResultNoVulnerable
}
