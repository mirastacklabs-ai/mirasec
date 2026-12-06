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

var tlsGroupSplit = regexp.MustCompile("[:,; \t\r\n{}\\[\\]()&\"'`/=]+")

// classicalGroupTokens are the normalized classical group/curve names (plan D.4.3).
var classicalGroupTokens = map[string]bool{
	"X25519": true, "X448": true, "P224": true, "P256": true, "P384": true, "P521": true,
	"CURVEP224": true, "CURVEP256": true, "CURVEP384": true, "CURVEP521": true,
	"SECP224R1": true, "SECP256R1": true, "SECP384R1": true, "SECP521R1": true, "PRIME256V1": true, "SECP256K1": true,
	"FFDHE2048": true, "FFDHE3072": true, "FFDHE4096": true, "FFDHE6144": true, "FFDHE8192": true,
	"BRAINPOOLP256R1": true, "BRAINPOOLP384R1": true, "BRAINPOOLP512R1": true,
}

// hybridGroupConstant matches a normalized hybrid or pure ML-KEM group constant
// in prefix form (X25519MLKEM768, SECP384R1MLKEM1024, P521KYBER1024, MLKEM768,
// X25519KYBER768DRAFT00) or NSS suffix form (MLKEM768X25519). In an unquoted
// expression an identifier or call name that merely contains MLKEM or KYBER
// (without_mlkem, strip_kyber) is not one.
var hybridGroupConstant = regexp.MustCompile(`^(?:(?:X25519|X448|SECP\d+R1|P\d+|CURVEP\d+|BRAINPOOLP\d+R1)?(?:MLKEM|KYBER)\d+(?:DRAFT\d+)?|(?:MLKEM|KYBER)\d+(?:X25519|X448|SECP\d+R1|P\d+|CURVEP\d+))$`)

// delegatedGroups matches an unquoted field value that only references a group
// list defined in the scanned repo: DEFAULT_KX_GROUPS or ALL_KX_GROUPS by a bare
// name or a crate::/self::/super:: path, optionally behind &, Cow::Borrowed(...)
// and conversions (.to_vec(), .into()). That definition is reported by its own
// rule, so the reference is not a second site. A path through another crate
// (rustls::crypto::aws_lc_rs::DEFAULT_KX_GROUPS, provider::DEFAULT_KX_GROUPS) is
// not matched: nothing in the repo reports that list, so the reference stays a
// TLS-KEX-CONFIGURABLE site.
var delegatedGroups = regexp.MustCompile(`^&?\s*(?:Cow::Borrowed\(\s*&?\s*)?(?:(?:crate|self|super)::(?:\w+::)*)?(?:DEFAULT|ALL)_KX_GROUPS\s*\)?(?:\.(?:to_vec|to_owned|into|clone)\(\))*$`)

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
// that names no known group (not a group list: dropped), a placeholder or type
// name, or a reference to an in-repo list (delegatedGroups). An unquoted
// expression starting with "=" is a list definition's initializer (the
// definition rule captures from "="): it is a site and never a reference.
func classifyTLSGroups(expr string, quoted bool) (name string, tokens []string) {
	expr = cleanGroupExpr(expr, quoted)
	if !quoted {
		body := strings.TrimSpace(expr)
		if !strings.HasPrefix(body, "=") {
			// a field rule captures its closing delimiter; whitespace was collapsed
			body = strings.TrimSpace(strings.TrimRight(body, ",};"))
			if notGroupExprs[body] || delegatedGroups.MatchString(body) {
				return "", nil
			}
		}
	}
	tokens = tlsGroupTokens(expr)
	hybrid, classical, opaque := false, false, false
	for _, t := range tokens {
		switch {
		case strings.Contains(t, "MLKEM") || strings.Contains(t, "KYBER"):
			// in a string literal every name is a group name; in code only a
			// literal group constant is (an identifier decides nothing)
			if quoted || hybridGroupConstant.MatchString(t) {
				hybrid = true
			} else {
				opaque = true
			}
		case classicalGroupTokens[t]:
			classical = true
		}
	}
	switch {
	case opaque:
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

// cleanGroupExpr prepares a raw tls-groups capture (whitespace not yet
// collapsed) for tokenizing, so that only code or literal text decides the
// outcome: comments (// to the end of the line, /* */) and line-continuation
// backslashes are dropped. For a quoted capture only the contents of its string
// literals are kept, adjacent literals concatenated ("X25519:" /* x */ "P-256"
// is X25519:P-256); a capture taken from inside the quotes is all literal. For
// an unquoted capture, literals are kept with their quotes (a "//" inside one
// is not a comment). Whitespace is collapsed to single spaces.
func cleanGroupExpr(s string, quoted bool) string {
	if t := strings.TrimSpace(s); quoted && (t == "" || strings.IndexByte("\"'`", t[0]) < 0) {
		return strings.Join(strings.Fields(s), " ")
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == '"' || c == '\'' || c == '`':
			if !quoted {
				b.WriteByte(c)
			}
			j := i + 1
			for j < len(s) && s[j] != c {
				if s[j] == '\\' && j+1 < len(s) {
					if s[j+1] != '\n' && s[j+1] != '\r' {
						if !quoted {
							b.WriteByte('\\')
						}
						b.WriteByte(s[j+1])
					}
					j += 2
					continue
				}
				b.WriteByte(s[j])
				j++
			}
			if j < len(s) && !quoted {
				b.WriteByte(c)
			}
			i = j + 1
		case strings.HasPrefix(s[i:], "//"):
			if k := strings.IndexByte(s[i:], '\n'); k >= 0 {
				i += k
			} else {
				i = len(s)
			}
			sep(&b, quoted)
		case strings.HasPrefix(s[i:], "/*"):
			if k := strings.Index(s[i+2:], "*/"); k >= 0 {
				i += k + 4
			} else {
				i = len(s)
			}
			sep(&b, quoted)
		case c == '\\':
			// a line continuation outside a literal
			sep(&b, quoted)
			i++
		default:
			if !quoted {
				b.WriteByte(c)
			}
			i++
		}
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

// sep separates code tokens around a dropped comment or continuation; literal
// contents (quoted) are concatenated as the compiler does.
func sep(b *strings.Builder, quoted bool) {
	if !quoted {
		b.WriteByte(' ')
	}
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
