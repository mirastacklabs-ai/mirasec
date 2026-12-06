package quantum

import (
	"context"
	"testing"

	"github.com/mirastacklabs-ai/mirasec/pkg/models"
	"github.com/mirastacklabs-ai/mirasec/signatures"
)

func testPolicies(t *testing.T) map[string]Policy {
	t.Helper()
	emb, err := LoadPolicyFromFS(signatures.FS, "standards/quantum-policy.yaml")
	if err != nil {
		t.Fatalf("load embedded policy: %v", err)
	}
	return map[string]Policy{"default": LoadDefaultPolicy(), "fallback": fallbackPolicy(), "yaml": emb}
}

func TestClassify_NameMatchingTable(t *testing.T) {
	vulnerable := []string{
		"RSA", "RSA-2048", "RSA/ECB/PKCS1PADDING", "RSAENGINE", "RSAPRIVATEKEY", "RSAKEYGENPARAMETERSPEC", "OAEPENCODING",
		"RSASSA-PSS", "RSAES-OAEP", "EC", "EC-P256", "ECC", "ECDSA", "ECDH", "ECDHE", "ECIES", "DH", "DHE", "DSA",
		"ED25519", "ED448", "EDDSA", "XDH", "X25519",
		"SHA256WITHECDSA", "SHA1WITHECDSA", "SHA256WITHDSA", "MD5WITHRSA", "SHA224WITHRSA", "NONEWITHRSA", "SHA256WITHRSA",
	}
	safe := []string{
		"SECURERANDOM", "OS-URANDOM-SECRETS", "IMPORT-JAVA-SECURITY", "SECURERANDOM-INSTANCE", "AES", "AES-256-GCM",
		"AES/ECB/PKCS5PADDING", "3DES_EDE", "DESEDE", "HMAC-SHA256", "SHA256", "HKDF",
		"ML-KEM-768", "ML-DSA-65", "SLH-DSA-SHA2-128S", "X25519MLKEM768", "KYBER768", "DILITHIUM3",
	}
	pqc := map[string]bool{"ML-KEM-768": true, "ML-DSA-65": true, "SLH-DSA-SHA2-128S": true, "X25519MLKEM768": true, "KYBER768": true, "DILITHIUM3": true}
	for pn, pol := range testPolicies(t) {
		c := NewClassifier(pol)
		for _, n := range vulnerable {
			f := c.Classify(context.Background(), models.CryptoAsset{AssetType: "algorithm", Name: n})
			if !f.Vulnerable {
				t.Errorf("%s: %q should be vulnerable (reason %q)", pn, n, f.Reason)
			} else if f.Reason != "public_key_shor" {
				t.Errorf("%s: %q reason = %q, want public_key_shor", pn, n, f.Reason)
			}
		}
		for _, n := range safe {
			f := c.Classify(context.Background(), models.CryptoAsset{AssetType: "algorithm", Name: n})
			if f.Vulnerable {
				t.Errorf("%s: %q must not be vulnerable (reason %q)", pn, n, f.Reason)
			}
			if f.Reason == "public_key_shor" {
				t.Errorf("%s: %q must not be public_key_shor", pn, n)
			}
			if pqc[n] && f.Reason != "post_quantum" {
				t.Errorf("%s: %q reason = %q, want post_quantum", pn, n, f.Reason)
			}
		}
	}
}

func TestDefaultPolicyCoversYAMLKeys(t *testing.T) {
	ps := testPolicies(t)
	norm := func(s string) string { return normalizeKey(s) }
	for i, ym := range ps["yaml"].Mappings {
		if !ym.Classify.Vulnerable || len(ym.Match.AnyNamePrefix) == 0 {
			continue
		}
		have := map[string]bool{}
		for _, dm := range ps["fallback"].Mappings {
			if dm.Match.AssetType != ym.Match.AssetType {
				continue
			}
			for _, k := range dm.Match.AnyNamePrefix {
				have[norm(k)] = true
			}
		}
		for _, k := range ym.Match.AnyNamePrefix {
			if !have[norm(k)] {
				t.Errorf("yaml mapping %d (%s): key %q missing from fallbackPolicy", i, ym.Match.AssetType, k)
			}
		}
	}
}
