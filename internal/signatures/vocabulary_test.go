package signatures_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/mirastacklabs-ai/mirasec/internal/profile"
	"github.com/mirastacklabs-ai/mirasec/internal/quantum"
	"github.com/mirastacklabs-ai/mirasec/internal/signatures"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
	sigfs "github.com/mirastacklabs-ai/mirasec/signatures"
	"github.com/xeipuuv/gojsonschema"
	"gopkg.in/yaml.v3"
)

type vocabRow struct {
	name, assetType, usage string
	vulnerable             bool
	priority, reason       string
	category               string // profile.Category; "" = not applicable (no deadline)
}

const (
	shor = "public_key_shor"
	pq   = "post_quantum"
)

// vocabRows is plan D.3 row by row.
func vocabRows() []vocabRow {
	var rows []vocabRow
	add := func(assetType, usage string, vuln bool, prio, reason, cat string, names ...string) {
		for _, n := range names {
			rows = append(rows, vocabRow{n, assetType, usage, vuln, prio, reason, cat})
		}
	}
	// RSA family: category by name/usage
	add("algorithm", "signature", true, "P0", shor, profile.Signatures, "RSA", "RSASSA-PKCS1-v1_5", "RSA-PSS", "SHA256withRSA", "SHA384withRSA", "SHA256WithRSA", "ECDSAWithSHA256", "ECDSAWithSHA384")
	add("algorithm", "key_exchange", true, "P0", shor, profile.KeyEstablishment, "RSA", "RSA-OAEP")
	// signatures
	add("algorithm", "signature", true, "P0", shor, profile.Signatures, "DSA", "ECDSA", "SM2", "EdDSA", "Ed25519", "Ed448", "ECDSA_NISTP256_SHA256", "ECDSA_NISTP384_SHA384", "RSA_PKCS1_SHA256", "RSA_PKCS1_SHA384", "RSA_PSS_SHA256", "RSA_PSS_SHA384")
	// key establishment
	add("algorithm", "key_exchange", true, "P0", shor, profile.KeyEstablishment, "ECDH", "X25519", "X448", "DH", "ElGamal", "FFDHE2048", "FFDHE3072", "FFDHE4096", "FFDHE6144", "FFDHE8192")
	// curves: by usage
	for _, u := range []string{"signature", "key_exchange"} {
		cat := profile.Signatures
		if u == "key_exchange" {
			cat = profile.KeyEstablishment
		}
		add("algorithm", u, true, "P0", shor, cat, "EC", "P-256", "P-384", "P-521", "secp256r1", "secp384r1", "secp521r1", "secp256k1", "prime256v1", "brainpoolP256r1", "brainpoolP384r1", "brainpoolP512r1")
	}
	// JOSE: P1, signatures
	add("algorithm", "signature", true, "P1", shor, profile.Signatures, "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "ES256K")
	add("certificate", "signature", true, "P0", shor, profile.Signatures, "X.509")
	for _, u := range []string{"signature", "key_exchange"} {
		cat := profile.Signatures
		if u == "key_exchange" {
			cat = profile.KeyEstablishment
		}
		add("key", u, true, "P0", shor, cat, "PRIVATE-KEY", "PUBLIC-KEY")
	}
	add("protocol", "key_exchange", true, "P0", shor, profile.KeyEstablishment, "TLS-KEX-CLASSICAL")
	add("protocol", "key_exchange", true, "P1", shor, profile.KeyEstablishment, "TLS-KEX-CONFIGURABLE", "TLS-KEX-LIBRARY-DEFAULT")
	add("protocol", "key_exchange", false, "P3", pq, "", "TLS-KEX-HYBRID-MLKEM")
	add("algorithm", "key_exchange", false, "P3", pq, "", "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM768", "MLKEM1024", "ML-KEM-768", "ML-KEM-1024")
	add("algorithm", "signature", false, "P3", pq, "", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-256f")
	return rows
}

func TestPolicyVocabulary(t *testing.T) {
	c := quantum.NewClassifier(quantum.LoadDefaultPolicy())
	for _, r := range vocabRows() {
		a := models.CryptoAsset{AssetType: r.assetType, Name: strings.ToUpper(r.name), Usage: r.usage}
		f := c.Classify(context.Background(), a)
		if f.Vulnerable != r.vulnerable || f.Priority != r.priority || f.Reason != r.reason {
			t.Errorf("%s/%s (%s): got vulnerable=%v %s %s, want %v %s %s", r.assetType, r.name, r.usage, f.Vulnerable, f.Priority, f.Reason, r.vulnerable, r.priority, r.reason)
		}
		if r.category != "" {
			got := profile.Category(profile.Subject{Asset: a.Name, Usage: r.usage, Reason: f.Reason})
			if got != r.category {
				t.Errorf("%s (%s): category %q, want %q", r.name, r.usage, got, r.category)
			}
		}
	}
}

func TestPolicyVocabulary_TLSNotes(t *testing.T) {
	c := quantum.NewClassifier(quantum.LoadDefaultPolicy())
	f := c.Classify(context.Background(), models.CryptoAsset{AssetType: "protocol", Name: "TLS-KEX-CONFIGURABLE", Usage: "key_exchange"})
	if !strings.Contains(f.Notes, "X25519MLKEM768") {
		t.Errorf("configurable note: %q", f.Notes)
	}
	f = c.Classify(context.Background(), models.CryptoAsset{AssetType: "protocol", Name: "TLS-KEX-LIBRARY-DEFAULT", Usage: "key_exchange"})
	if !strings.Contains(f.Notes, "library defaults") {
		t.Errorf("library-default note: %q", f.Notes)
	}
}

// legacyNonAlgorithmNames are pattern names in embedded packs that are not
// public-key algorithms (library inventory, RNGs, AEAD ciphers) and that the
// policy intentionally leaves unclassified. Keep this list to genuinely
// non-algorithm names: a public-key name without a policy row is a bug.
var legacyNonAlgorithmNames = map[string]string{
	"SecureRandom":     "RNG, not public-key",
	"AEAD":             "symmetric AEAD marker in the rust deps pack",
	"org.bouncycastle": "library inventory name",
}

// Every literal pattern name of every embedded pack must classify to a policy
// row, except the commented legacy names above.
func TestEmbeddedRuleNamesClassify(t *testing.T) {
	c := quantum.NewClassifier(quantum.LoadDefaultPolicy())
	n := 0
	err := fs.WalkDir(sigfs.FS, "codescan", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".yaml") {
			return err
		}
		b, err := fs.ReadFile(sigfs.FS, p)
		if err != nil {
			return err
		}
		var doc struct {
			Patterns []struct {
				Name      string `yaml:"name"`
				AssetType string `yaml:"assetType"`
				Usage     string `yaml:"usage"`
				Role      string `yaml:"role"`
			} `yaml:"patterns"`
		}
		if err := yaml.Unmarshal(b, &doc); err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		for _, pt := range doc.Patterns {
			// role patterns take their name from the TLS post-pass
			if pt.Name == "" || pt.Role != "" {
				continue
			}
			n++
			if _, ok := legacyNonAlgorithmNames[pt.Name]; ok {
				continue
			}
			at := pt.AssetType
			if at == "" {
				at = "algorithm"
			}
			f := c.Classify(context.Background(), models.CryptoAsset{AssetType: at, Name: strings.ToUpper(pt.Name), Usage: pt.Usage})
			if f.Reason == "no_policy_match" {
				t.Errorf("%s: %s %q has no policy row", p, at, pt.Name)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		t.Fatal("no named patterns checked: the walk or the yaml shape is wrong")
	}
	t.Logf("checked %d named patterns", n)
}

// Every embedded rule file parses and validates against rules.schema.json; a
// file that does not would be skipped silently by the lenient loader.
func TestEmbeddedRuleFilesParseAndValidate(t *testing.T) {
	sb, err := sigfs.FS.ReadFile("codescan/rules.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	schema, err := gojsonschema.NewSchema(gojsonschema.NewBytesLoader(sb))
	if err != nil {
		t.Fatal(err)
	}
	files := 0
	err = fs.WalkDir(sigfs.FS, "codescan", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".yaml") {
			return err
		}
		files++
		b, err := fs.ReadFile(sigfs.FS, p)
		if err != nil {
			return err
		}
		var doc map[string]any
		if err := yaml.Unmarshal(b, &doc); err != nil {
			t.Errorf("%s: does not parse: %v", p, err)
			return nil
		}
		jb, err := json.Marshal(doc)
		if err != nil {
			t.Errorf("%s: %v", p, err)
			return nil
		}
		res, err := schema.Validate(gojsonschema.NewBytesLoader(jb))
		if err != nil {
			t.Errorf("%s: %v", p, err)
			return nil
		}
		for _, e := range res.Errors() {
			t.Errorf("%s: schema: %s", p, e)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files == 0 {
		t.Fatal("no embedded rule files found")
	}
}

type countingStore struct{ created int }

func (c *countingStore) CreateSignature(ctx context.Context, s store.Signature) error {
	c.created++
	return nil
}
func (c *countingStore) UpdateSignature(ctx context.Context, s store.Signature) error { return nil }
func (c *countingStore) GetSignature(ctx context.Context, id string) (*store.Signature, error) {
	return nil, nil
}

// The embedded seed path fails on a broken file; the lenient path skips it.
func TestSeedEmbeddedSignatures_FailsOnBrokenFile(t *testing.T) {
	sb, _ := sigfs.FS.ReadFile("codescan/rules.schema.json")
	good := "signatureId: ok\nlanguage: go\npatterns:\n  - signatureId: p\n    type: regex\n    value: x\n"
	cases := map[string]string{
		"bad-yaml.yaml":  "signatureId: x\ndescription: unquoted: colon\nlanguage: go\n",
		"no-schema.yaml": "signatureId: y\nlanguage: go\nunknownKey: 1\npatterns:\n  - signatureId: p\n    type: regex\n    value: x\n",
		"no-id.yaml":     "language: go\npatterns:\n  - signatureId: p\n    type: regex\n    value: x\n",
	}
	for name, body := range cases {
		fsys := fstest.MapFS{
			"codescan/rules.schema.json": {Data: sb},
			"codescan/ok.yaml":           {Data: []byte(good)},
			"codescan/" + name:           {Data: []byte(body)},
		}
		if _, _, err := signatures.SeedEmbeddedSignatures(context.Background(), &countingStore{}, fsys, "codescan"); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: strict seed error = %v, want an error naming the file", name, err)
		}
		cs := &countingStore{}
		if _, _, err := signatures.SeedSignatures(context.Background(), cs, fsys, "codescan"); err != nil || cs.created != 1 {
			t.Errorf("%s: lenient seed: err %v created %d, want skip + 1 created", name, err, cs.created)
		}
	}
}

func TestSeedEmbeddedSignatures_EmbeddedSetLoads(t *testing.T) {
	for _, base := range []string{"codescan", "endpointscan"} {
		cs := &countingStore{}
		if _, _, err := signatures.SeedEmbeddedSignatures(context.Background(), cs, sigfs.FS, base); err != nil || cs.created == 0 {
			t.Fatalf("%s: err %v created %d", base, err, cs.created)
		}
	}
}
