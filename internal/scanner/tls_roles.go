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

// otherCurveToken matches, in a quoted list, a classical named group outside
// classicalGroupTokens (secp192r1, secp224k1, sect283k1, curve25519,
// prime192v1, brainpoolP320r1, P-192, ffdhe1024): a literal naming only such
// groups is a classical list, not "no group list". CURVE needs a digit so a
// word like "curves" is not a group.
var otherCurveToken = regexp.MustCompile(`^(?:SECP\d+\w*|SECT\d+\w*|PRIME\d+V\d|BRAINPOOL\w+|CURVE\w*\d\w*|P\d{3}|FFDHE\d+)$`)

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
// TLS-KEX-CONFIGURABLE site. A bare name use-imported from another crate is
// not in-repo either (classifyTLSGroupsIn). Group 1 = the path, 2 = the name.
var delegatedGroups = regexp.MustCompile(`^&?\s*(?:Cow::Borrowed\(\s*&?\s*)?((?:crate|self|super)::(?:\w+::)*)?((?:DEFAULT|ALL)_KX_GROUPS)\s*\)?(?:\.(?:to_vec|to_owned|into|clone)\(\))*$`)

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
func classifyTLSGroups(expr string, quoted bool, lang string) (name string, tokens []string) {
	return classifyTLSGroupsIn(expr, quoted, lang, nil)
}

// classifyTLSGroupsIn is classifyTLSGroups with the file's context: imported
// holds the list names (DEFAULT_KX_GROUPS, ALL_KX_GROUPS) the file use-imports
// from another crate (rustExternalKxImports). A bare reference to such a name
// is not in-repo, so it stays a site.
func classifyTLSGroupsIn(expr string, quoted bool, lang string, imported map[string]bool) (name string, tokens []string) {
	lang = strings.ToLower(lang)
	expr = cleanGroupExpr(expr, quoted, lang)
	// the placeholder and in-repo list handling is Rust's: a Go or C expression
	// that merely uses the words bool, str or DEFAULT_KX_GROUPS is an expression
	if !quoted && lang == "rust" {
		body := strings.TrimSpace(expr)
		if !strings.HasPrefix(body, "=") {
			// a field rule captures its closing delimiter; whitespace was collapsed
			body = strings.TrimSpace(strings.TrimRight(body, ",};"))
			if notGroupExprs[body] {
				return "", nil
			}
			// a bare name imported from another crate is not in-repo
			if m := delegatedGroups.FindStringSubmatch(body); m != nil && (m[1] != "" || !imported[m[2]]) {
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
		case classicalGroupTokens[t], quoted && otherCurveToken.MatchString(t):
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
// is not a comment). In Python, Ruby, shell and YAML a "#" starts a line
// comment too. In Rust an unquoted lifetime ('a, 'static) opens no literal.
// Whitespace is collapsed to single spaces.
func cleanGroupExpr(s string, quoted bool, lang string) string {
	lang = strings.ToLower(lang)
	// hashComments: "#" starts a comment; hashNeedsSpace: only at the start of a
	// line or after whitespace (shell and YAML: "a#b" is a word, not a comment)
	hashComments, hashNeedsSpace := false, false
	switch lang {
	case "python", "ruby":
		hashComments = true
	case "shell", "yaml":
		hashComments, hashNeedsSpace = true, true
	}
	if t := strings.TrimSpace(s); quoted && (t == "" || strings.IndexByte("\"'`", t[0]) < 0) {
		return strings.Join(strings.Fields(s), " ")
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == '\'' && !quoted && lang == "rust" && rustLifetimeAt(s, i):
			// a lifetime is not a literal: it opens nothing and decides nothing
			b.WriteByte(c)
			i++
		case c == '"' || c == '\'' || c == '`':
			if !quoted {
				b.WriteByte(c)
			}
			j := i + 1
			for j < len(s) && s[j] != c {
				// an escape (\n, \t, \", \x..) separates names; a backslash before
				// a newline continues the literal; a Go raw string has no escapes
				if s[j] == '\\' && c != '`' && j+1 < len(s) {
					switch {
					case s[j+1] == '\n':
						j += 2
					case s[j+1] == '\r' && j+2 < len(s) && s[j+2] == '\n':
						j += 3
					default:
						b.WriteByte(' ')
						j += 2
					}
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
		case hashComments && c == '#' && (!hashNeedsSpace || i == 0 || strings.IndexByte(" \t\r\n", s[i-1]) >= 0):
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

// rustLifetimeAt reports whether the quote at s[i] is a Rust lifetime ('a,
// 'static, '_) rather than a char literal: an identifier follows and the quote
// is not closed two bytes on ('a' is a char). After "&" or "<" an identifier
// always makes it a lifetime.
func rustLifetimeAt(s string, i int) bool {
	if i+1 >= len(s) {
		return false
	}
	if n := s[i+1]; n != '_' && (n < 'a' || n > 'z') && (n < 'A' || n > 'Z') {
		return false
	}
	if i > 0 && (s[i-1] == '&' || s[i-1] == '<') {
		return true
	}
	return i+2 >= len(s) || s[i+2] != '\''
}

// sep separates code tokens around a dropped comment or continuation; literal
// contents (quoted) are concatenated as the compiler does.
func sep(b *strings.Builder, quoted bool) {
	if !quoted {
		b.WriteByte(' ')
	}
}

var (
	rustUseStmt = regexp.MustCompile(`(?m)^[ \t]*(?:pub(?:\([^)]*\))?[ \t]+)?use[ \t]+([^;]+);`)
	rustModDecl = regexp.MustCompile(`(?m)^[ \t]*(?:pub(?:\([^)]*\))?[ \t]+)?mod[ \t]+(\w+)`)
	rustKxName  = regexp.MustCompile(`\b(?:DEFAULT|ALL)_KX_GROUPS\b`)
)

// rustExternalKxImports returns the kx list names (DEFAULT_KX_GROUPS,
// ALL_KX_GROUPS) a Rust file use-imports from another crate. A use path is
// in-repo when it starts with crate, self or super, or with a module the file
// declares (mod kx; use kx::DEFAULT_KX_GROUPS). A glob import (*) from another
// crate may bring either name in, so it counts for both.
func rustExternalKxImports(content string) map[string]bool {
	out := map[string]bool{}
	if !strings.Contains(content, "use") {
		return out
	}
	local := map[string]bool{"crate": true, "self": true, "super": true}
	for _, m := range rustModDecl.FindAllStringSubmatch(content, -1) {
		local[m[1]] = true
	}
	for _, m := range rustUseStmt.FindAllStringSubmatch(content, -1) {
		path := strings.TrimPrefix(strings.TrimSpace(m[1]), "::")
		root := path
		if i := strings.IndexAny(root, ":{ \t\n"); i >= 0 {
			root = root[:i]
		}
		if local[root] {
			continue
		}
		for _, n := range rustKxName.FindAllString(path, -1) {
			out[n] = true
		}
		if strings.Contains(path, "*") {
			out["DEFAULT_KX_GROUPS"], out["ALL_KX_GROUPS"] = true, true
		}
	}
	return out
}

// applyTLSRoles is the per-file TLS post-pass: tls-groups matches become one of
// the three group kinds (or are dropped), and tls-context matches become
// TLS-KEX-LIBRARY-DEFAULT only when no groups match of the file survived.
func applyTLSRoles(dets []orderedDetection, lang, content string) []orderedDetection {
	var imported map[string]bool
	if lang == "rust" && strings.Contains(content, "_KX_GROUPS") {
		imported = rustExternalKxImports(content)
	}
	out := dets[:0:0]
	var contexts []orderedDetection
	groupsSurvived := false
	for _, od := range dets {
		role, _ := od.det.Metadata["role"].(string)
		switch role {
		case "tls-groups":
			quoted, _ := od.det.Metadata["tlsQuoted"].(bool)
			delete(od.det.Metadata, "tlsQuoted")
			name, tokens := classifyTLSGroupsIn(od.det.ComponentName, quoted, lang, imported)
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
