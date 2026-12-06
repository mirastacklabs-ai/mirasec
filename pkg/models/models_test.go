package models

import (
	"encoding/json"
	"testing"
	"time"

	uuid "github.com/gofrs/uuid/v5"
)

func TestCBOMEnvelope_JSONIncludesGitURL(t *testing.T) {
	b := []byte(`{"specVersion":"1.6"}`)
	id := uuid.NewV5(NamespaceUUID, "test-scan")
	env, err := NewCBOMEnvelope(id, "proj", b, time.Now().UTC(), "https://example.com/repo.git")
	if err != nil {
		t.Fatalf("NewCBOMEnvelope failed: %v", err)
	}
	out, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("json.Marshal failed: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(out, &decoded); err != nil {
		t.Fatalf("json.Unmarshal failed: %v", err)
	}
	if decoded["gitUrl"] != "https://example.com/repo.git" {
		t.Fatalf("expected gitUrl to be present and equal, got: %v", decoded["gitUrl"])
	}
}

func TestNewScanIDFromSubmission_UniqueForIdenticalInputs(t *testing.T) {
	ts := time.Date(2026, 1, 2, 3, 4, 5, 6, time.UTC)
	a := NewScanIDFromSubmission("src", "proj", ts)
	b := NewScanIDFromSubmission("src", "proj", ts)
	if a == b {
		t.Fatalf("two submissions with identical inputs collided: %s", a)
	}
	if a.Version() != 7 || b.Version() != 7 {
		t.Fatalf("want UUIDv7, got v%d and v%d", a.Version(), b.Version())
	}
}

func TestNewEventID_UniqueV7(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 1000; i++ {
		id := NewEventID()
		if id.Version() != 7 {
			t.Fatalf("want UUIDv7, got v%d", id.Version())
		}
		if seen[id.String()] {
			t.Fatalf("duplicate event id %s", id)
		}
		seen[id.String()] = true
	}
}
