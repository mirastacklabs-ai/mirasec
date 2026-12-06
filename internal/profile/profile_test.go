package profile

import (
	"os"
	"reflect"
	"strings"
	"testing"
)

var wantIDs = []string{"ca-cccs", "eu", "nist-ir8547", "uk-ncsc", "us-eo14412"}

func TestIDs_ExactlyFive(t *testing.T) {
	if got := IDs(); !reflect.DeepEqual(got, wantIDs) {
		t.Fatalf("IDs() = %v, want %v", got, wantIDs)
	}
}

func TestUnverifiedIDsAbsent(t *testing.T) {
	for _, id := range []string{"cnsa2", "cnsa-2.0", "au-asd", "asd", "sg", "jp", "in", "eu-2035", "omb-m-26-15", "us-omb", "nsa"} {
		if _, err := Get(id); err == nil {
			t.Errorf("profile %q must not ship (unverified)", id)
		}
	}
}

func TestGet_UnknownListsValidIDs(t *testing.T) {
	_, err := Get("nope")
	if err == nil {
		t.Fatal("want error")
	}
	for _, id := range wantIDs {
		if !strings.Contains(err.Error(), id) {
			t.Errorf("error %q lacks id %s", err, id)
		}
	}
}

func TestEveryProfileIsSourced(t *testing.T) {
	for _, id := range IDs() {
		p, err := Get(id)
		if err != nil {
			t.Fatal(err)
		}
		if p.Name == "" || p.Jurisdiction == "" || p.Instrument == "" || p.Scope == "" || len(p.Milestones) == 0 {
			t.Errorf("%s: incomplete profile %+v", id, p)
		}
		ids := map[string]bool{}
		for _, m := range p.Milestones {
			if m.ID == "" || ids[m.ID] {
				t.Errorf("%s: bad or duplicate milestone id %q", id, m.ID)
			}
			ids[m.ID] = true
			if m.Label == "" || m.Date == "" {
				t.Errorf("%s/%s: label/date empty", id, m.ID)
			}
			if strings.TrimSpace(m.Quote) == "" {
				t.Errorf("%s/%s: empty quote", id, m.ID)
			}
			if !strings.HasPrefix(m.Source, "https://") {
				t.Errorf("%s/%s: source %q is not https", id, m.ID, m.Source)
			}
			if m.Retrieved != "2026-12-06" {
				t.Errorf("%s/%s: retrieved %q", id, m.ID, m.Retrieved)
			}
			switch m.Category {
			case "key-establishment", "signatures", "all-public-key", "info":
			default:
				t.Errorf("%s/%s: bad category %q", id, m.ID, m.Category)
			}
		}
		for _, ref := range []string{p.Deadline.KeyEstablishment, p.Deadline.Signatures, p.Deadline.Unknown} {
			if !ids[ref] {
				t.Errorf("%s: deadline refers to unknown milestone %q", id, ref)
			}
		}
	}
}

func TestDeadlineFor_Table(t *testing.T) {
	type c struct {
		name string
		s    Subject
		want map[string]string // profile id -> deadline ("" = no deadline)
	}
	shor := "public_key_shor"
	all := func(v string) map[string]string {
		return map[string]string{"nist-ir8547": v, "us-eo14412": v, "uk-ncsc": v, "eu": v, "ca-cccs": v}
	}
	cases := []c{
		{"RSA unknown use", Subject{"RSA", "", shor}, map[string]string{
			"nist-ir8547": "2035 (disallowed; deprecated after 2030)", "us-eo14412": "2030-12-31", "uk-ncsc": "2035", "eu": "2030-12-31", "ca-cccs": "2035-12-31"}},
		{"RSA signature use", Subject{"RSA", "signature", shor}, map[string]string{
			"nist-ir8547": "2035 (disallowed; deprecated after 2030)", "us-eo14412": "2031-12-31", "uk-ncsc": "2035", "eu": "2030-12-31", "ca-cccs": "2035-12-31"}},
		{"RSA key exchange use", Subject{"RSA", "key_exchange", shor}, map[string]string{
			"nist-ir8547": "2035 (disallowed; deprecated after 2030)", "us-eo14412": "2030-12-31", "uk-ncsc": "2035", "eu": "2030-12-31", "ca-cccs": "2035-12-31"}},
		{"ECDSA", Subject{"ECDSA", "", shor}, map[string]string{
			"nist-ir8547": "2035 (disallowed; deprecated after 2030)", "us-eo14412": "2031-12-31", "uk-ncsc": "2035", "eu": "2030-12-31", "ca-cccs": "2035-12-31"}},
		{"ECDH", Subject{"ECDH", "", shor}, map[string]string{
			"nist-ir8547": "2035 (disallowed; deprecated after 2030)", "us-eo14412": "2030-12-31", "uk-ncsc": "2035", "eu": "2030-12-31", "ca-cccs": "2035-12-31"}},
		{"Ed25519", Subject{"Ed25519", "", shor}, map[string]string{
			"nist-ir8547": "2035 (disallowed; deprecated after 2030)", "us-eo14412": "2031-12-31", "uk-ncsc": "2035", "eu": "2030-12-31", "ca-cccs": "2035-12-31"}},
		{"AES-128 symmetric", Subject{"AES-128", "encryption", "symmetric_margin"}, all("")},
		{"SHA-1 hash", Subject{"SHA-1", "hash", "weak_hash"}, all("")},
		{"post quantum", Subject{"ML-KEM-768", "key_exchange", "post_quantum"}, all("")},
	}
	for _, tc := range cases {
		for _, id := range wantIDs {
			p, _ := Get(id)
			got, inst, ok := p.DeadlineFor(tc.s)
			want := tc.want[id]
			if want == "" {
				if ok || got != "" {
					t.Errorf("%s/%s: want no deadline, got %q", tc.name, id, got)
				}
				continue
			}
			if !ok || got != want {
				t.Errorf("%s/%s: got %q ok=%v, want %q", tc.name, id, got, ok, want)
			}
			if inst != p.Instrument {
				t.Errorf("%s/%s: instrument %q", tc.name, id, inst)
			}
		}
	}
}

func TestQuotesCharacterExact(t *testing.T) {
	// spot-check against deadline-sources.md section C
	checks := map[string]string{
		"us-eo14412/ke":           "transition all HVAs and high impact systems to use PQC for key establishment by December 31, 2030;",
		"us-eo14412/sig":          "transition all HVAs and high impact systems to use PQC for digital signatures by December 31, 2031;",
		"uk-ncsc/complete":        "Complete migration to PQC of all your systems, services and products",
		"ca-cccs/remaining":       "End of 2035: Completion of PQC migration of remaining systems",
		"nist-ir8547/ke-disallow": "Disallowed after 2035",
	}
	for k, q := range checks {
		pid, mid, _ := strings.Cut(k, "/")
		p, _ := Get(pid)
		found := false
		for _, m := range p.Milestones {
			if m.ID == mid && m.Quote == q {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: quote not found verbatim", k)
		}
	}
}

// docs/deadlines.md must carry every quote, source and scope caveat of the
// profiles, so the docs cannot drift from profiles.yaml.
func TestDocsMatchProfiles(t *testing.T) {
	b, err := os.ReadFile("../../docs/deadlines.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(b)
	for _, id := range IDs() {
		p, _ := Get(id)
		for _, want := range []string{"`" + p.ID + "`", p.Instrument, p.Scope} {
			if !strings.Contains(doc, want) {
				t.Errorf("%s: docs lack %q", id, want)
			}
		}
		for _, m := range p.Milestones {
			for _, want := range []string{m.Quote, m.Source} {
				if !strings.Contains(doc, want) {
					t.Errorf("%s/%s: docs lack %q", id, m.ID, want)
				}
			}
		}
	}
	if !strings.Contains(doc, "Dates are as stated by each instrument, retrieved 2026-12-06. Not legal advice; check the source for your obligations.") {
		t.Error("docs lack the disclaimer")
	}
}
