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
