package scanner

import (
	"regexp"
	"strings"
)

// TLS key-exchange asset names produced by the tls-context / tls-groups roles.
const (
	tlsKexClassical    = "TLS-KEX-CLASSICAL"
	tlsKexHybrid       = "TLS-KEX-HYBRID-MLKEM"
	tlsKexConfigurable = "TLS-KEX-CONFIGURABLE"
	tlsKexDefault      = "TLS-KEX-LIBRARY-DEFAULT"
)

var tlsGroupSplit = regexp.MustCompile("[:,; \t\r\n{}\\[\\]()&\"'`/]+")

// classicalGroupTokens are the normalized classical group/curve names (plan D.4.3).
var classicalGroupTokens = map[string]bool{
	"X25519": true, "X448": true, "P256": true, "P384": true, "P521": true,
	"CURVEP256": true, "CURVEP384": true, "CURVEP521": true,
	"SECP256R1": true, "SECP384R1": true, "SECP521R1": true, "PRIME256V1": true, "SECP256K1": true,
	"FFDHE2048": true, "FFDHE3072": true, "FFDHE4096": true, "FFDHE6144": true, "FFDHE8192": true,
	"BRAINPOOLP256R1": true, "BRAINPOOLP384R1": true, "BRAINPOOLP512R1": true,
}

// hybridGroupConstant matches a normalized literal hybrid group constant
// (X25519MLKEM768, SECP384R1MLKEM1024, MLKEM768, X25519KYBER768DRAFT00). An
// identifier or call name that merely contains MLKEM or KYBER is not one.
var hybridGroupConstant = regexp.MustCompile(`^(?:X25519|X448|SECP256R1|SECP384R1|P256|P384|CURVEP256|CURVEP384)?(?:MLKEM|KYBER)\d+(?:DRAFT\d+)?$`)

// delegatedGroups matches an unquoted expression that is only a reference to a
// library default group list (DEFAULT_KX_GROUPS, ALL_KX_GROUPS), optionally
// wrapped in Cow::Borrowed(...), & or .to_vec(): the list's own definition is
// reported as a site, so the reference is not a second one. The field rule
// captures the closing delimiter, which tells a field value from the
// definition `static DEFAULT_KX_GROUPS: ... = ALL_KX_GROUPS` (still a site).
var delegatedGroups = regexp.MustCompile(`^&?\s*(?:Cow::Borrowed\(\s*&?\s*)?(?:\w+::)*(?:DEFAULT|ALL)_KX_GROUPS\s*\)?(?:\.to_vec\(\))?\s*[,}\n;]$`)

// notGroupExprs are single-word captures that are placeholders or type names
// (a struct field declaration, a pattern), not group expressions.
var notGroupExprs = map[string]bool{
	"_": true, "usize": true, "isize": true, "u8": true, "u16": true, "u32": true, "u64": true,
	"i32": true, "i64": true, "bool": true, "str": true, "String": true,
}

// tlsGroupTokens parses a group-list expression into normalized tokens.
func tlsGroupTokens(expr string) []string {
	var out []string
	// "::" is a path separator (Rust), not a list separator
	expr = strings.ReplaceAll(expr, "::", ".")
	for _, raw := range tlsGroupSplit.Split(expr, -1) {
		// an excluded group (OpenSSL "-X25519MLKEM768", "!X", GnuTLS "-GROUP-X")
		// is not configured: skip it
		if strings.HasPrefix(raw, "-") || strings.HasPrefix(raw, "!") {
			continue
		}
		t := strings.TrimLeft(raw, "?*+")
		up := strings.ToUpper(t)
		// GnuTLS-style prefixes: +GROUP-X25519, CURVE-SECP256R1 (after the sign)
		up = strings.TrimPrefix(strings.TrimPrefix(up, "GROUP-"), "CURVE-")
		if i := strings.LastIndex(up, "."); i >= 0 {
			up = up[i+1:]
		}
		up = strings.NewReplacer("-", "", "_", "").Replace(up)
		if up != "" {
			out = append(out, up)
		}
	}
	return out
}

// classifyTLSGroups classifies a group-list expression. quoted is true when the
// expression is a string literal. name is "" when the expression is a literal
// that names no known group (not a group list: dropped).
func classifyTLSGroups(expr string, quoted bool) (name string, tokens []string) {
	if !quoted {
		trimmed := strings.TrimRight(strings.TrimSpace(expr), ",};\n \t")
		if notGroupExprs[trimmed] || delegatedGroups.MatchString(strings.TrimSpace(expr)) {
			return "", nil
		}
	}
	tokens = tlsGroupTokens(expr)
	hybrid, classical, opaque := false, false, false
	for _, t := range tokens {
		switch {
		case strings.Contains(t, "MLKEM") || strings.Contains(t, "KYBER"):
			if hybridGroupConstant.MatchString(t) {
				hybrid = true
			} else {
				opaque = true
			}
		case classicalGroupTokens[t]:
			classical = true
		}
	}
	switch {
	case opaque && !quoted:
		// an identifier or call name decides nothing: the list is computed
		return tlsKexConfigurable, tokens
	case hybrid:
		return tlsKexHybrid, tokens
	case classical:
		return tlsKexClassical, tokens
	case quoted:
		return "", nil
	}
	return tlsKexConfigurable, tokens
}

// applyTLSRoles is the per-file TLS post-pass: tls-groups matches become one of
// the three group kinds (or are dropped), and tls-context matches become
// TLS-KEX-LIBRARY-DEFAULT only when no groups match of the file survived.
func applyTLSRoles(dets []orderedDetection) []orderedDetection {
	out := dets[:0:0]
	var contexts []orderedDetection
	groupsSurvived := false
	for _, od := range dets {
		role, _ := od.det.Metadata["role"].(string)
		switch role {
		case "tls-groups":
			quoted, _ := od.det.Metadata["tlsQuoted"].(bool)
			delete(od.det.Metadata, "tlsQuoted")
			name, tokens := classifyTLSGroups(od.det.ComponentName, quoted)
			if name == "" {
				continue
			}
			groupsSurvived = true
			od.det.ComponentName = name
			od.det.Metadata["tlsGroups"] = tokens
			setTLSKexMeta(od.det.Metadata)
			out = append(out, od)
		case "tls-context":
			contexts = append(contexts, od)
		default:
			out = append(out, od)
		}
	}
	if !groupsSurvived {
		for _, od := range contexts {
			od.det.ComponentName = tlsKexDefault
			setTLSKexMeta(od.det.Metadata)
			out = append(out, od)
		}
	}
	return out
}

func setTLSKexMeta(m map[string]any) {
	m["assetType"] = "protocol"
	m["usage"] = "key_exchange"
}
