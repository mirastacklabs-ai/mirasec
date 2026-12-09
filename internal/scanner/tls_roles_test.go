package scanner

import (
	"path/filepath"
	"reflect"
	"testing"

	"github.com/mirastacklabs-ai/mirasec/internal/store"
)

func TestClassifyTLSGroups(t *testing.T) {
	cases := []struct {
		expr   string
		quoted bool
		name   string
		tokens []string
	}{
		{`"X25519:P-256"`, true, "TLS-KEX-CLASSICAL", []string{"X25519", "P256"}},
		{`"X25519MLKEM768:X25519"`, true, "TLS-KEX-HYBRID-MLKEM", []string{"X25519MLKEM768", "X25519"}},
		{`SSLNamedGroups`, false, "TLS-KEX-CONFIGURABLE", []string{"SSLNAMEDGROUPS"}},
		{`"a:b"`, true, "", nil},
		{`[]tls.CurveID{tls.X25519MLKEM768, tls.X25519}`, false, "TLS-KEX-HYBRID-MLKEM", []string{"CURVEID", "X25519MLKEM768", "X25519"}},
		{`[]tls.CurveID{tls.CurveP256, tls.CurveP384}`, false, "TLS-KEX-CLASSICAL", []string{"CURVEID", "CURVEP256", "CURVEP384"}},
		{`"+GROUP-X25519"`, true, "TLS-KEX-CLASSICAL", []string{"X25519"}},
		{`?X25519MLKEM768`, false, "TLS-KEX-HYBRID-MLKEM", []string{"X25519MLKEM768"}},
		{`"*?X25519MLKEM768:-CURVE-secp256r1"`, true, "TLS-KEX-HYBRID-MLKEM", []string{"X25519MLKEM768"}}, // the "-CURVE-..." token is an exclusion
		{`&[kx_group::X25519, kx_group::SECP384R1]`, false, "TLS-KEX-CLASSICAL", []string{"X25519", "SECP384R1"}},
		{`'prime256v1'`, true, "TLS-KEX-CLASSICAL", []string{"PRIME256V1"}},
		{`config.Groups`, false, "TLS-KEX-CONFIGURABLE", []string{"GROUPS"}},
		{`"X25519:-X25519MLKEM768"`, true, "TLS-KEX-CLASSICAL", []string{"X25519"}},
		{`"X25519:!X25519MLKEM768:P-256"`, true, "TLS-KEX-CLASSICAL", []string{"X25519", "P256"}},
		{`"NORMAL:-GROUP-ALL:+GROUP-X25519:-GROUP-X25519MLKEM768"`, true, "TLS-KEX-CLASSICAL", []string{"NORMAL", "X25519"}},
		{`"-X25519MLKEM768"`, true, "", nil},
		{`"FFDHE2048:X25519Kyber768Draft00"`, true, "TLS-KEX-HYBRID-MLKEM", []string{"FFDHE2048", "X25519KYBER768DRAFT00"}},
		{`without_mlkem(groups)`, false, "TLS-KEX-CONFIGURABLE", []string{"WITHOUTMLKEM", "GROUPS"}},
		{`strip_kyber(g)`, false, "TLS-KEX-CONFIGURABLE", []string{"STRIPKYBER", "G"}},
		{`DEFAULT_KX_GROUPS,`, false, "", nil},
		// a bare reference (no delimiter: the last field of a struct literal) is in-repo
		{`ALL_KX_GROUPS`, false, "", nil},
		{`DEFAULT_KX_GROUPS)`, false, "", nil},
		{`ALL_KX_GROUPS.to_vec().into(),`, false, "", nil},
		{`self::DEFAULT_KX_GROUPS),`, false, "", nil},
		{`super::kx::DEFAULT_KX_GROUPS)`, false, "", nil},
		// a list owned by another crate is reported nowhere else: the reference is the site
		{`rustls::crypto::aws_lc_rs::DEFAULT_KX_GROUPS.to_vec(),`, false, "TLS-KEX-CONFIGURABLE", []string{"TOVEC"}},
		{`rustls_aws_lc_rs::ALL_KX_GROUPS),`, false, "TLS-KEX-CONFIGURABLE", []string{"ALLKXGROUPS"}},
		{`provider::DEFAULT_KX_GROUPS,`, false, "TLS-KEX-CONFIGURABLE", []string{"DEFAULTKXGROUPS"}},
		// a list definition's initializer (captured from "=") is a site, never a reference
		{`= ALL_KX_GROUPS`, false, "TLS-KEX-CONFIGURABLE", []string{"ALLKXGROUPS"}},
		{`= &[SECP384R1, X25519, SECP256R1]`, false, "TLS-KEX-CLASSICAL", []string{"SECP384R1", "X25519", "SECP256R1"}},
		{`= [X25519MLKEM768, X25519]`, false, "TLS-KEX-HYBRID-MLKEM", []string{"X25519MLKEM768", "X25519"}},
		{`Cow::Borrowed(crate::ALL_KX_GROUPS),`, false, "", nil},
		{`MY_GROUPS,`, false, "TLS-KEX-CONFIGURABLE", []string{"MYGROUPS"}},
		{`usize,`, false, "", nil},
		{`vec![X25519MLKEM768, filter_mlkem(x)]`, false, "TLS-KEX-CONFIGURABLE", []string{"VEC!", "X25519MLKEM768", "FILTERMLKEM", "X"}},
		// quoted literals: any MLKEM/KYBER token is hybrid (NSS suffix form included)
		{`"mlkem768x25519"`, true, "TLS-KEX-HYBRID-MLKEM", []string{"MLKEM768X25519"}},
		{`"mlkem768x25519:x25519"`, true, "TLS-KEX-HYBRID-MLKEM", []string{"MLKEM768X25519", "X25519"}},
		{`"SecP256r1MLKEM768"`, true, "TLS-KEX-HYBRID-MLKEM", []string{"SECP256R1MLKEM768"}},
		{`"p521_kyber1024:secp521r1"`, true, "TLS-KEX-HYBRID-MLKEM", []string{"P521KYBER1024", "SECP521R1"}},
		// string literals inside an unquoted list are literal group names too
		{`new String[]{"mlkem768x25519", "x25519"}`, false, "TLS-KEX-HYBRID-MLKEM", []string{"NEW", "STRING", "MLKEM768X25519", "X25519"}},
		// comments and line continuations between literals decide nothing
		{"\"X25519:\" /* TODO add MLKEM */ \\\n            \"P-256\"", true, "TLS-KEX-CLASSICAL", []string{"X25519", "P256"}},
		{`"X25519MLKEM768:" /* hybrid first */ "X25519"`, true, "TLS-KEX-HYBRID-MLKEM", []string{"X25519MLKEM768", "X25519"}},
		{"\"X25519:\" // kyber768 next year\n \"P-256\"", true, "TLS-KEX-CLASSICAL", []string{"X25519", "P256"}},
		{"pick_groups(&base) // X25519MLKEM768 first\n", false, "TLS-KEX-CONFIGURABLE", []string{"PICKGROUPS", "BASE"}},
		// escapes inside a literal separate names (N2); a Go raw string has none (N3)
		{`"P-256\n"`, true, "TLS-KEX-CLASSICAL", []string{"P256"}},
		{`"X25519\nP-256"`, true, "TLS-KEX-CLASSICAL", []string{"X25519", "P256"}},
		{`"X25519\tP-256"`, true, "TLS-KEX-CLASSICAL", []string{"X25519", "P256"}},
		// other named curves are classical in a quoted list (N6)
		{`"secp192r1"`, true, "TLS-KEX-CLASSICAL", []string{"SECP192R1"}},
		{`"secp224k1"`, true, "TLS-KEX-CLASSICAL", []string{"SECP224K1"}},
		{`"sect283k1:sect571r1"`, true, "TLS-KEX-CLASSICAL", []string{"SECT283K1", "SECT571R1"}},
		{`"curve25519"`, true, "TLS-KEX-CLASSICAL", []string{"CURVE25519"}},
		{`"prime192v1"`, true, "TLS-KEX-CLASSICAL", []string{"PRIME192V1"}},
		{`"brainpoolP320r1"`, true, "TLS-KEX-CLASSICAL", []string{"BRAINPOOLP320R1"}},
		{`"P-192"`, true, "TLS-KEX-CLASSICAL", []string{"P192"}},
		{`"ffdhe1024"`, true, "TLS-KEX-CLASSICAL", []string{"FFDHE1024"}},
		{`"curves"`, true, "", nil},
		{`"secp256r1mlkem768x"`, true, "TLS-KEX-HYBRID-MLKEM", []string{"SECP256R1MLKEM768X"}},
		// smaller and non-NIST classical curves
		{`"P-224"`, true, "TLS-KEX-CLASSICAL", []string{"P224"}},
		{`"secp224r1:brainpoolP256r1"`, true, "TLS-KEX-CLASSICAL", []string{"SECP224R1", "BRAINPOOLP256R1"}},
		{`"secp256k1"`, true, "TLS-KEX-CLASSICAL", []string{"SECP256K1"}},
		{`"brainpoolP384r1:brainpoolP512r1"`, true, "TLS-KEX-CLASSICAL", []string{"BRAINPOOLP384R1", "BRAINPOOLP512R1"}},
		// a CamelCase name is a value in Java or Go; the Rust field rule keeps type names out
		{`GroupList,`, false, "TLS-KEX-CONFIGURABLE", []string{"GROUPLIST"}},
	}
	for _, c := range cases {
		name, tokens := classifyTLSGroups(c.expr, c.quoted, "rust")
		if name != c.name || !reflect.DeepEqual(tokens, c.tokens) {
			t.Errorf("%s: got %q %v, want %q %v", c.expr, name, tokens, c.name, c.tokens)
		}
	}
}

func TestRustExternalKxImports(t *testing.T) {
	cases := []struct {
		src  string
		want map[string]bool
	}{
		{"use rustls::crypto::ring::DEFAULT_KX_GROUPS;\n", map[string]bool{"DEFAULT_KX_GROUPS": true}},
		{"use rustls_aws_lc_rs::{\n    ALL_KX_GROUPS as G,\n};\n", map[string]bool{"ALL_KX_GROUPS": true}},
		{"pub use ::provider::*;\n", map[string]bool{"DEFAULT_KX_GROUPS": true, "ALL_KX_GROUPS": true}},
		{"use crate::kx::DEFAULT_KX_GROUPS;\nuse super::ALL_KX_GROUPS;\nuse self::x::*;\n", map[string]bool{}},
		{"pub(crate) mod kx;\npub use kx::{ALL_KX_GROUPS, DEFAULT_KX_GROUPS};\n", map[string]bool{}},
		{"mod kx {\n}\nuse kx::DEFAULT_KX_GROUPS;\n", map[string]bool{}},
		{"// use rustls::DEFAULT_KX_GROUPS;\nuse rustls::crypto::CryptoProvider;\n", map[string]bool{}},
	}
	for _, c := range cases {
		got := rustExternalKxImports(c.src)
		if len(got) != len(c.want) {
			t.Errorf("%q: got %v, want %v", c.src, got, c.want)
			continue
		}
		for k := range c.want {
			if !got[k] {
				t.Errorf("%q: got %v, want %v", c.src, got, c.want)
			}
		}
	}
}

func TestClassifyTLSGroupsImportedList(t *testing.T) {
	ext := map[string]bool{"DEFAULT_KX_GROUPS": true}
	if name, _ := classifyTLSGroupsIn(`DEFAULT_KX_GROUPS.to_vec(),`, false, "rust", ext); name != "TLS-KEX-CONFIGURABLE" {
		t.Errorf("imported DEFAULT_KX_GROUPS: got %q", name)
	}
	if name, _ := classifyTLSGroupsIn(`ALL_KX_GROUPS)`, false, "rust", ext); name != "" {
		t.Errorf("in-repo ALL_KX_GROUPS: got %q", name)
	}
	if name, _ := classifyTLSGroupsIn(`crate::DEFAULT_KX_GROUPS)`, false, "rust", ext); name != "" {
		t.Errorf("crate:: path is in-repo whatever the imports: got %q", name)
	}
}

func TestCleanGroupExpr(t *testing.T) {
	cases := []struct {
		in     string
		quoted bool
		lang   string
		want   string
	}{
		{"pick(x) // X25519MLKEM768 first\n", false, "", "pick(x)"},
		{"vec![\n X25519, // MLKEM768 later\n P256]", false, "", "vec![ X25519, P256]"},
		{"&[X25519 /* , MLKEM768 */, P256]", false, "", "&[X25519 , P256]"},
		{"a /* unterminated", false, "", "a"},
		{`cfg.get("a//b") // c`, false, "", `cfg.get("a//b")`},
		{"\"X25519:\" /* TODO add MLKEM */ \\\n          \"P-256\"", true, "", "X25519:P-256"},
		{"\"X25519:\" // \"kyber\" later\n \"P-256\"", true, "", "X25519:P-256"},
		{"\"X25519:\" + \"P-256\"", true, "", "X25519:P-256"},
		{`'prime256v1'`, true, "", "prime256v1"},
		{`X25519:P-256`, true, "", "X25519:P-256"}, // captured inside the quotes
		{`"P-256\n"`, true, "", "P-256"},
		{"`X25519\\nP-256`", true, "", `X25519\nP-256`}, // Go raw string: no escapes
		{"\"a\\\"b\"", true, "", "a b"},
		// Rust lifetimes open no literal (N4); a char literal still does
		{"foo(&'a x) // MLKEM768 first", false, "rust", "foo(&'a x)"},
		{"foo(&'a x, &'b y) // MLKEM768", false, "rust", "foo(&'a x, &'b y)"},
		{"Vec<&'static str>(x) // MLKEM768", false, "rust", "Vec<&'static str>(x)"},
		{"f::<'a>(x) // MLKEM768", false, "rust", "f::<'a>(x)"},
		{"pick('x', y) // MLKEM768", false, "rust", "pick('x', y)"},
		{"pick('/', y) // MLKEM768", false, "rust", "pick('/', y)"},
		// '#' line comments in Python, Ruby, shell and YAML; not in C or Go
		{"pick(x) # X25519MLKEM768 first\n", false, "python", "pick(x)"},
		{"[x, y] # MLKEM768\n+ z", false, "ruby", "[x, y] + z"},
		{"groups=a # MLKEM768", false, "shell", "groups=a"},
		{"\"X25519:\" # kyber768\n \"P-256\"", true, "python", "X25519:P-256"},
		{`cfg("a#b") # MLKEM768`, false, "python", `cfg("a#b")`},
		{"#define G X25519 // c", false, "c", "#define G X25519"},
		{"a # b", false, "go", "a # b"},
		{"a#b # c", false, "shell", "a#b"},
		{"x=a#MLKEM768", false, "shell", "x=a#MLKEM768"},
		{"#MLKEM768\nx", false, "yaml", "x"},
		{"a #b", false, "YAML", "a"},
	}
	for _, c := range cases {
		if got := cleanGroupExpr(c.in, c.quoted, c.lang); got != c.want {
			t.Errorf("%q: got %q, want %q", c.in, got, c.want)
		}
	}
}

func tlsSigs() []store.Signature {
	return []store.Signature{{ID: "tls", Language: "c", PatternsJSON: `[
	 {"type":"regex","value":"\\bSSL_CTX_new\\s*\\(","role":"tls-context"},
	 {"type":"regex","value":"\\bSSL_CTX_set1_groups_list\\s*\\([^,]*,\\s*([^)]*)\\)","role":"tls-groups"}]`}}
}

func TestDetector_TLSRolesPerFileContext(t *testing.T) {
	files := map[string]string{
		"ctx_only.c":     "void f() {\n  SSL_CTX_new(m);\n}\n",
		"groups.c":       "void f() {\n  SSL_CTX_new(m);\n  SSL_CTX_set1_groups_list(c, \"X25519:P-256\");\n}\n",
		"hybrid.c":       "SSL_CTX_new(m);\nSSL_CTX_set1_groups_list(c, \"X25519MLKEM768:X25519\");\n",
		"configurable.c": "SSL_CTX_new(m);\nSSL_CTX_set1_groups_list(c, cfg->groups);\n",
		"literal.c":      "SSL_CTX_new(m);\nSSL_CTX_set1_groups_list(c, \"a:b\");\n",
	}
	got := map[string][]string{}
	for _, d := range detectDir(t, tlsSigs(), 2, files) {
		f := filepath.Base(d.Evidence[0].File)
		got[f] = append(got[f], d.ComponentName)
		if d.Metadata["assetType"] != "protocol" || d.Metadata["usage"] != "key_exchange" {
			t.Errorf("%s: metadata %v", f, d.Metadata)
		}
	}
	want := map[string][]string{
		"ctx_only.c":     {"TLS-KEX-LIBRARY-DEFAULT"},
		"groups.c":       {"TLS-KEX-CLASSICAL"},
		"hybrid.c":       {"TLS-KEX-HYBRID-MLKEM"},
		"configurable.c": {"TLS-KEX-CONFIGURABLE"},
		"literal.c":      {"TLS-KEX-LIBRARY-DEFAULT"}, // dropped groups literal => no groups site survives
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v\nwant %v", got, want)
	}
}

func TestDetector_TLSGroupsWithoutCaptureIsRejected(t *testing.T) {
	sig := store.Signature{ID: "tls", Language: "c", PatternsJSON: `[
	 {"type":"regex","value":"\\bSSL_CTX_set1_groups_list\\s*\\(","role":"tls-groups"}]`}
	dets := detectDir(t, []store.Signature{sig}, 1, map[string]string{"a.c": "SSL_CTX_set1_groups_list(c, \"X25519\");\n"})
	if len(dets) != 0 {
		t.Fatalf("a tls-groups pattern without capture group 1 must be rejected, got %+v", dets)
	}
}

func TestClassifyTLSGroupsLifetimeComment(t *testing.T) {
	// a lifetime must not open a literal that swallows the trailing comment
	with, _ := classifyTLSGroups("foo(&'a x) // MLKEM768 first", false, "rust")
	without, _ := classifyTLSGroups("foo(&'a x)", false, "rust")
	if with != "TLS-KEX-CONFIGURABLE" || with != without {
		t.Errorf("lifetime + comment: got %q, without comment %q", with, without)
	}
	// a '#' comment in Python does not decide the outcome
	if got, _ := classifyTLSGroups("pick(g) # X25519MLKEM768 first\n", false, "python"); got != "TLS-KEX-CONFIGURABLE" {
		t.Errorf("python # comment: got %q", got)
	}
}

func TestClassifyTLSGroupsPlaceholdersRustOnly(t *testing.T) {
	// the placeholder and in-repo list handling is Rust's; other languages keep the words
	for _, e := range []string{"bool", "str", "usize,", "_", "String", "DEFAULT_KX_GROUPS,", "crate::DEFAULT_KX_GROUPS)"} {
		for _, lang := range []string{"go", "c", "cpp", "java", "python", ""} {
			if name, _ := classifyTLSGroups(e, false, lang); name != "TLS-KEX-CONFIGURABLE" {
				t.Errorf("%s %q: got %q, want TLS-KEX-CONFIGURABLE", lang, e, name)
			}
		}
		if name, _ := classifyTLSGroups(e, false, "rust"); name != "" {
			t.Errorf("rust %q: got %q, want dropped", e, name)
		}
	}
}
