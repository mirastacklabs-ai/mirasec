package mcp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	uuid "github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/app"
	"github.com/mirastacklabs-ai/mirasec/internal/profile"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

// profileBackend serves three findings: RSA signature, ECDH, AES-128.
type profileBackend struct{ fakeBackend }

var pIDs = [3]uuid.UUID{uuid.Must(uuid.NewV4()), uuid.Must(uuid.NewV4()), uuid.Must(uuid.NewV4())}

func (*profileBackend) QuantumFindings(context.Context, uuid.UUID) ([]models.QuantumFinding, error) {
	return []models.QuantumFinding{
		{AssetID: pIDs[0], Vulnerable: true, Priority: "P0", Reason: "public_key_shor"},
		{AssetID: pIDs[1], Vulnerable: true, Priority: "P0", Reason: "public_key_shor"},
		{AssetID: pIDs[2], Vulnerable: true, Priority: "P2", Reason: "symmetric_margin"},
	}, nil
}

func (*profileBackend) Assets(context.Context, uuid.UUID) (map[uuid.UUID]models.CryptoAsset, error) {
	return map[uuid.UUID]models.CryptoAsset{
		pIDs[0]: {ID: pIDs[0], Name: "RSA", Usage: "signature"},
		pIDs[1]: {ID: pIDs[1], Name: "ECDH", Usage: "key_exchange"},
		pIDs[2]: {ID: pIDs[2], Name: "AES-128", Usage: "encryption"},
	}, nil
}

type readiness struct {
	Profile      string `json:"profile"`
	ProfileScope string `json:"profileScope"`
	Findings     []struct {
		Reason             string `json:"reason"`
		Deadline           string `json:"deadline"`
		DeadlineInstrument string `json:"deadlineInstrument"`
	} `json:"findings"`
}

func TestGetQuantum_WithProfile(t *testing.T) {
	c := newClient(t, &profileBackend{})
	res := c.call("get_quantum_readiness", map[string]any{"scanId": fakeID.String(), "profile": "us-eo14412"})
	if res["isError"] == true {
		t.Fatal(text(t, res))
	}
	var r readiness
	if err := json.Unmarshal([]byte(text(t, res)), &r); err != nil {
		t.Fatal(err)
	}
	if r.Profile != "us-eo14412" || !strings.Contains(r.ProfileScope, "excl. NSS") {
		t.Errorf("profile=%q scope=%q", r.Profile, r.ProfileScope)
	}
	got := map[string]string{}
	for _, f := range r.Findings {
		got[f.Reason+f.Deadline] = f.DeadlineInstrument
	}
	for _, want := range []string{"public_key_shor2031-12-31", "public_key_shor2030-12-31", "symmetric_margin"} {
		if _, ok := got[want]; !ok {
			t.Errorf("missing %q in %v", want, got)
		}
	}
	if got["public_key_shor2031-12-31"] != "Executive Order 14412" {
		t.Errorf("instrument = %q", got["public_key_shor2031-12-31"])
	}
}

func TestGetQuantum_WithoutProfileHasNoDeadlineFields(t *testing.T) {
	c := newClient(t, &profileBackend{})
	res := c.call("get_quantum_readiness", map[string]any{"scanId": fakeID.String()})
	if res["isError"] == true {
		t.Fatal(text(t, res))
	}
	if s := text(t, res); strings.Contains(s, "deadline") || strings.Contains(s, "profile") {
		t.Errorf("no profile must not add fields:\n%s", s)
	}
}

func TestGetQuantum_InvalidProfileIsToolError(t *testing.T) {
	c := newClient(t, &profileBackend{})
	res := c.call("get_quantum_readiness", map[string]any{"scanId": fakeID.String(), "profile": "cnsa2"})
	if res["isError"] != true {
		t.Fatalf("want isError: %v", res)
	}
	for _, id := range profile.IDs() {
		if !strings.Contains(text(t, res), id) {
			t.Errorf("message lacks %s: %s", id, text(t, res))
		}
	}
}

func TestGetQuantum_ProfileSchemaEnum(t *testing.T) {
	for _, tool := range listTools(t, newClient(t, &fakeBackend{})) {
		props := tool["inputSchema"].(map[string]any)["properties"].(map[string]any)
		p, has := props["profile"]
		if tool["name"] != "get_quantum_readiness" {
			if has {
				t.Errorf("%s must not take a profile", tool["name"])
			}
			continue
		}
		if !has {
			t.Fatal("get_quantum_readiness lacks profile")
		}
		pm := p.(map[string]any)
		var enum []string
		for _, e := range pm["enum"].([]any) {
			enum = append(enum, e.(string))
		}
		if strings.Join(enum, ",") != strings.Join(profile.IDs(), ",") || pm["type"] != "string" {
			t.Errorf("profile schema = %v", pm)
		}
		if !strings.Contains(strings.ToLower(pm["description"].(string)), "default") {
			t.Errorf("description must state the default: %v", pm["description"])
		}
	}
}

func TestGetQuantum_RealAppProfile(t *testing.T) {
	a, err := app.New(context.Background(), app.Options{DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })
	c := newClient(t, a)
	res := c.call("scan_source", map[string]any{"path": "../../testdata/fixtures/cryptoapp", "wait_seconds": 50})
	var sum struct {
		ScanID string `json:"scanId"`
	}
	if err := json.Unmarshal([]byte(text(t, res)), &sum); err != nil || sum.ScanID == "" {
		t.Fatalf("%v: %s", err, text(t, res))
	}
	res = c.call("get_quantum_readiness", map[string]any{"scanId": sum.ScanID, "profile": "uk-ncsc"})
	if res["isError"] == true || !strings.Contains(text(t, res), `"deadline": "2035"`) {
		t.Fatalf("%s", text(t, res))
	}
}
