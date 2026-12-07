package signatures_test

import (
	"regexp"
	"strings"
	"testing"

	sigfs "github.com/mirastacklabs-ai/mirasec/signatures"
	"gopkg.in/yaml.v3"
)

// TestJavaStoreLoadTrustSplit checks keystore-load and truststore-load over every
// short name built from the letters of "trust" (both cases) and a filler: a name
// containing "trust" (any case) is reported by truststore-load only; any other
// *KeyStore / *Keystore name by keystore-load only.
var trustStoreName = regexp.MustCompile(`(?i)trust\w*store$`)

func TestJavaStoreLoadTrustSplit(t *testing.T) {
	b, err := sigfs.FS.ReadFile("codescan/java/rules/java-pk-tls.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Patterns []struct {
			SignatureID string `yaml:"signatureId"`
			Value       string `yaml:"value"`
		} `yaml:"patterns"`
	}
	if err := yaml.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	res := map[string]*regexp.Regexp{}
	for _, p := range doc.Patterns {
		if p.SignatureID == "keystore-load" || p.SignatureID == "truststore-load" {
			res[p.SignatureID] = regexp.MustCompile(p.Value)
		}
	}
	key, trust := res["keystore-load"], res["truststore-load"]
	if key == nil || trust == nil {
		t.Fatalf("rules not found: %v", res)
	}

	letters := []string{"t", "r", "u", "s", "T", "R", "U", "S", "x"}
	prefixes := []string{""}
	for n, frontier := 1, []string{""}; n <= 5; n++ {
		var next []string
		for _, p := range frontier {
			for _, l := range letters {
				next = append(next, p+l)
			}
		}
		prefixes = append(prefixes, next...)
		frontier = next
	}
	prefixes = append(prefixes, "xtrust", "ttrust", "trtrust", "trutrust", "trustrust", "trusxtrust", "my_trusted", "serverTRUST", "clientTrustedX", "trus", "client")
	suffixes := []string{"KeyStore", "keyStore", "Keystore", "keystore", "Store"}
	checked := 0
	for _, p := range prefixes {
		for _, s := range suffixes {
			name := p + s
			line := "        " + name + ".load(in, pw);"
			gotKey, gotTrust := key.MatchString(line), trust.MatchString(line)
			hasTrust := strings.Contains(strings.ToLower(name), "trust")
			// truststore-load: "trust" then "store", not overlapping (truStore is neither)
			wantTrust := trustStoreName.MatchString(name)
			wantKey := !hasTrust && s != "Store"
			if gotKey != wantKey || gotTrust != wantTrust || (gotKey && gotTrust) {
				t.Fatalf("%s: keystore-load %v (want %v), truststore-load %v (want %v)", name, gotKey, wantKey, gotTrust, wantTrust)
			}
			checked++
		}
	}
	// a null load is neither
	for _, line := range []string{"ks.load(null, null);", "trustKeyStore.load(null, pw);"} {
		if key.MatchString(line) || trust.MatchString(line) {
			t.Errorf("%s: a null load is not a site", line)
		}
	}
	t.Logf("checked %d names", checked)
}
