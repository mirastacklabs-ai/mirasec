package cyclonedx

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
)

// canonicalize recursively sorts map keys so that JSON encoding is stable.
func canonicalize(v any) any {
	switch t := v.(type) {
	case map[string]any:
		// create a new map with sorted keys
		out := make(map[string]any, len(t))
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			out[k] = canonicalize(t[k])
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i := range t {
			out[i] = canonicalize(t[i])
		}
		return out
	default:
		return v
	}
}

// CanonicalizeJSON takes arbitrary JSON bytes and returns canonicalized JSON bytes
// with stable key ordering suitable for hashing and equality checks.
func CanonicalizeJSON(input []byte) ([]byte, error) {
	var v any
	if err := json.Unmarshal(input, &v); err != nil {
		return nil, err
	}
	canon := canonicalize(v)
	// Use Encoder with no extra whitespace
	out, err := json.Marshal(canon)
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ComputeBomHash computes the SHA-256 hex of canonicalized JSON bytes.
func ComputeBomHash(input []byte) (string, error) {
	c, err := CanonicalizeJSON(input)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(c)
	return hex.EncodeToString(sum[:]), nil
}
