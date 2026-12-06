package scanner

// Component represents a minimal CycloneDX component fragment produced by a detector.
type Component struct {
	Type        string `json:"type"`
	Language    string `json:"language,omitempty"`
	Group       string `json:"group,omitempty"`
	Name        string `json:"name"`
	Version     string `json:"version,omitempty"`
	PURL        string `json:"purl,omitempty"`
	Description string `json:"description,omitempty"`
}

// ToMap converts the component into a map that can be marshaled into CycloneDX JSON.
func (c Component) ToMap() map[string]any {
	out := map[string]any{"name": c.Name}
	if c.Type != "" {
		out["type"] = c.Type
	}
	if c.Language != "" {
		// CycloneDX components have no language field; keep it as a property
		out["properties"] = []map[string]any{{"name": "mirasec:language", "value": c.Language}}
	}
	if c.Group != "" {
		out["group"] = c.Group
	}
	if c.Version != "" {
		out["version"] = c.Version
	}
	if c.Description != "" {
		out["description"] = c.Description
	}
	if c.PURL != "" {
		out["purl"] = c.PURL
	}
	return out
}
