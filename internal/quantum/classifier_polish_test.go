package quantum

import (
	"context"
	"testing"
	"testing/fstest"

	"github.com/mirastacklabs-ai/mirasec/internal/logging"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

func classifyAll(t *testing.T, typ string, names []string, wantVuln bool) {
	t.Helper()
	for pn, pol := range testPolicies(t) {
		c := NewClassifier(pol)
		for _, n := range names {
			f := c.Classify(context.Background(), models.CryptoAsset{AssetType: typ, Name: n})
			if f.Vulnerable != wantVuln {
				t.Errorf("%s/%s: %q vulnerable=%v want %v (reason %q)", pn, typ, n, f.Vulnerable, wantVuln, f.Reason)
			}
		}
	}
}

// Q02
func TestPolish_MoreClassicalAlgorithms(t *testing.T) {
	classifyAll(t, "algorithm", []string{
		"ELGAMAL", "ELGAMAL-2048", "SM2", "SM2-SIGN", "GOST3410", "GOST3410-2012", "GOST R 34.10-2012", "GOST-R-34.10-2001",
		"DSS", "ELLIPTIC", "ELLIPTIC-P256",
	}, true)
}

// Q04: short keys must not match unrelated tokens.
func TestPolish_ShortKeyFalsePositives(t *testing.T) {
	classifyAll(t, "algorithm", []string{
		"DHCPV6", "DHCPD", "ECLIPSE", "ECMASCRIPT", "ECOSYSTEM", "ECS", "ECR", "PKCS12", "PSSH",
	}, false)
	classifyAll(t, "algorithm", []string{
		"EC", "EC-P256", "ECDSA", "ECDH", "ECDHE", "ECIES", "ECC", "ECP256", "DH", "DHE", "DH2048", "DSA", "DSA-1024",
		"PKCS1", "PKCS1-V1_5", "PSS", "ED25519", "ED448", "EDDSA",
	}, true)
}

// Q03: operator policy without a PQC mapping must still treat PQC/hybrids as safe.
func TestPolish_NoPQCMappingUsesBuiltin(t *testing.T) {
	var p Policy
	var m Mapping
	m.Match.AssetType = "algorithm"
	m.Match.AnyNamePrefix = []string{"RSA", "X25519", "ECDSA", "DSA"}
	m.Classify.Vulnerable = true
	m.Classify.Reason = "public_key_shor"
	p.Mappings = []Mapping{m}
	c := NewClassifier(p)
	for _, n := range []string{"X25519MLKEM768", "ML-DSA-65", "KYBER768", "SLH-DSA-SHA2-128S"} {
		f := c.Classify(context.Background(), models.CryptoAsset{AssetType: "algorithm", Name: n})
		if f.Vulnerable || f.Reason != "post_quantum" {
			t.Errorf("%q: vulnerable=%v reason=%q, want post_quantum", n, f.Vulnerable, f.Reason)
		}
	}
	if f := c.Classify(context.Background(), models.CryptoAsset{AssetType: "algorithm", Name: "RSA"}); !f.Vulnerable {
		t.Error("RSA must stay vulnerable")
	}
}

// Q06 + Q07: fallback on missing/malformed embedded YAML warns and returns the built-in policy.
func TestPolish_DefaultFallbackWarns(t *testing.T) {
	cases := map[string]fstest.MapFS{
		"missing":   {},
		"malformed": {"standards/quantum-policy.yaml": {Data: []byte("mappings: [unclosed\n  - : :")}},
	}
	for name, fsys := range cases {
		core, logs := observer.New(zapcore.WarnLevel)
		old := logging.Logger
		logging.Logger = zap.New(core).Sugar()
		p := loadDefaultFrom(fsys, "standards/quantum-policy.yaml")
		logging.Logger = old
		if len(p.Mappings) != len(fallbackPolicy().Mappings) {
			t.Errorf("%s: did not fall back to built-in policy", name)
		}
		if logs.Len() == 0 {
			t.Errorf("%s: expected a warning log on fallback", name)
		}
	}
}

func pqcKeys(p Policy) map[string]bool {
	out := map[string]bool{}
	for _, m := range p.Mappings {
		if !m.Classify.Vulnerable && m.Classify.Reason == "post_quantum" {
			for _, k := range m.Match.AnyNamePrefix {
				out[normalizeKey(k)] = true
			}
		}
	}
	return out
}

// Q07: PQC key parity YAML vs fallback (both directions).
func TestPolish_PQCKeyParity(t *testing.T) {
	ps := testPolicies(t)
	y, f := pqcKeys(ps["yaml"]), pqcKeys(ps["fallback"])
	if len(y) == 0 {
		t.Fatal("yaml has no PQC keys")
	}
	for k := range y {
		if !f[k] {
			t.Errorf("PQC key %q in yaml missing from fallback", k)
		}
	}
	for k := range f {
		if !y[k] {
			t.Errorf("PQC key %q in fallback missing from yaml", k)
		}
	}
}

// Q07: lowercase pattern ids / mixed-case names.
func TestPolish_LowercaseNames(t *testing.T) {
	classifyAll(t, "algorithm", []string{"rsa-generatekey", "SHA256withRSA", "sha256withecdsa", "ecdh"}, true)
}

// Q10: key-type assets use substring matching on the stripped name.
func TestPolish_KeyAssetsSubstring(t *testing.T) {
	classifyAll(t, "key", []string{
		"RSA PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "-----BEGIN PRIVATE KEY-----", "OPENSSH PRIVATE KEY", "PUBLIC KEY", "SSH2 PUBLIC KEY",
	}, true)
	classifyAll(t, "key", []string{"SECRET KEY", "API KEY", "SECRETS"}, false)
}
