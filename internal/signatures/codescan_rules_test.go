package signatures_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	uuid "github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/scanner"
	"github.com/mirastacklabs-ai/mirasec/internal/signatures"
	sigfs "github.com/mirastacklabs-ai/mirasec/signatures"
)

// scanSnippet seeds the embedded codescan rules, scans one file and returns the
// reported assets as "name@line" (the name as written in the source), sorted.
func scanSnippet(t *testing.T, file, content string) []string {
	t.Helper()
	st := newTestStore(t)
	if _, _, err := signatures.SeedSignatures(context.Background(), st, sigfs.FS, "codescan"); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, file), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	dets, err := scanner.NewCodescanDetector(st).Detect(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, a := range scanner.NormalizeDetectionsToCrypto(uuid.Nil, dets) {
		name, _ := a.Metadata["detectedName"].(string)
		if name == "" {
			name = a.Name
		}
		got = append(got, fmt.Sprintf("%s@%d", name, a.Evidence[0].LineStart))
	}
	sort.Strings(got)
	return got
}

func TestEmbeddedCodescanRules(t *testing.T) {
	rows := []struct {
		name, file, content string
		want                []string
	}{
		{"signature rsa", "T.java", `Signature.getInstance("SHA256withRSA");`, []string{"SHA256withRSA@1"}},
		{"signature ecdsa", "T.java", `Signature.getInstance("SHA256withECDSA");`, []string{"SHA256withECDSA@1"}},
		{"signature p1363", "T.java", `Signature.getInstance("SHA256withECDSAinP1363Format");`, []string{"SHA256withECDSAinP1363Format@1"}},
		{"keyfactory", "T.java", `KeyFactory.getInstance("EC");`, []string{"EC@1"}},
		{"keyagreement", "T.java", `KeyAgreement.getInstance("ECDH");`, []string{"ECDH@1"}},
		{"provider argument", "T.java", `KeyPairGenerator.getInstance("RSA", "BC");`, []string{"RSA@1"}},
		{"ec curve", "T.java", `var s = new ECGenParameterSpec("secp256r1");`, []string{"secp256r1@1"}},
		{"jws rs256", "T.java", `String a = "RS256";`, []string{"RS256@1"}},
		{"jws es256", "T.java", `case "ES256":`, []string{"ES256@1"}},
		{"jws ps512", "T.java", `static final String A = "PS512";`, []string{"PS512@1"}},
		{"securerandom new", "T.java", `var r = new SecureRandom();`, []string{"SecureRandom@1"}},
		{"securerandom getinstance", "T.java", `var r = SecureRandom.getInstance("SHA1PRNG");`, []string{"SHA1PRNG@1"}},
		{"bouncycastle import", "T.java", `import org.bouncycastle.x.Y;`, []string{"org.bouncycastle@1"}},
		{"kotlin", "T.kt", `val k = KeyFactory.getInstance("DSA")`, []string{"DSA@1"}},
		{"go rsa and ecdsa", "main.go", "package main\n\nvar a, _ = rsa.GenerateKey(r, 2048)\nvar b, _ = ecdsa.GenerateKey(c, r)\n",
			[]string{"ECDSA@4", "RSA@3"}},
		{"python import line is only a hint (R15)", "k.py", `from cryptography.hazmat.primitives.asymmetric import rsa, ec`,
			[]string{"from cryptography@1"}},
		{"python generate", "k.py", "a = rsa.generate_private_key(public_exponent=3, key_size=2048)\nb = ec.generate_private_key(c)\n",
			[]string{"EC@2", "RSA@1"}},
		{"direct eddsa", "T.java", `Signature.getInstance("EdDSA");`, []string{"EdDSA@1"}},
		{"direct ed25519", "T.java", `Signature.getInstance("Ed25519");`, []string{"Ed25519@1"}},
		// negatives
		{"eddsa literal is not a JOSE name", "T.java", `String a = "EdDSA";`, nil},
		{"hybrid comment", "T.java", "// hybrid mode\n", nil},
		{"gradle group", "deps.gradle", "compile group: 'x', name: 'y'\n", nil},
		{"jws longer literal", "T.java", `String s = "RS2560";`, nil},
		{"jws unquoted", "T.java", "int RS256 = 1; // RS256\n", nil},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			got := scanSnippet(t, r.file, r.content)
			if strings.Join(got, ",") != strings.Join(r.want, ",") {
				t.Fatalf("got %v, want %v", got, r.want)
			}
		})
	}
}
