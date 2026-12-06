package scanner

import (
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
		{`ALL_KX_GROUPS`, false, "TLS-KEX-CONFIGURABLE", []string{"ALLKXGROUPS"}},
		{`Cow::Borrowed(crate::ALL_KX_GROUPS),`, false, "", nil},
		{`MY_GROUPS,`, false, "TLS-KEX-CONFIGURABLE", []string{"MYGROUPS"}},
		{`usize,`, false, "", nil},
		{`vec![X25519MLKEM768, filter_mlkem(x)]`, false, "TLS-KEX-CONFIGURABLE", []string{"VEC!", "X25519MLKEM768", "FILTERMLKEM", "X"}},
	}
	for _, c := range cases {
		name, tokens := classifyTLSGroups(c.expr, c.quoted)
		if name != c.name || !reflect.DeepEqual(tokens, c.tokens) {
			t.Errorf("%s: got %q %v, want %q %v", c.expr, name, tokens, c.name, c.tokens)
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
		f := d.Evidence[0].File
		f = f[len(f)-len(filepathBase(f)):]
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

func filepathBase(p string) string {
	for i := len(p) - 1; i >= 0; i-- {
		if p[i] == '/' {
			return p[i+1:]
		}
	}
	return p
}

func TestDetector_TLSGroupsWithoutCaptureIsRejected(t *testing.T) {
	sig := store.Signature{ID: "tls", Language: "c", PatternsJSON: `[
	 {"type":"regex","value":"\\bSSL_CTX_set1_groups_list\\s*\\(","role":"tls-groups"}]`}
	dets := detectDir(t, []store.Signature{sig}, 1, map[string]string{"a.c": "SSL_CTX_set1_groups_list(c, \"X25519\");\n"})
	if len(dets) != 0 {
		t.Fatalf("a tls-groups pattern without capture group 1 must be rejected, got %+v", dets)
	}
}
