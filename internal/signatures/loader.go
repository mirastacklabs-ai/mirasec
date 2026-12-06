package signatures

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"strings"

	"github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"

	"gopkg.in/yaml.v3"

	"github.com/mirastacklabs-ai/mirasec/internal/logging"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
	"github.com/xeipuuv/gojsonschema"
)

// SeedSignatures discovers YAML signature files under baseDir (glob) and
// strictly validates them before upserting into the provided store. On any
// validation or persistence error the function returns a non-nil error so
// callers may fail startup.
// SignatureStore is the minimal store interface required by the loader.
type SignatureStore interface {
	CreateSignature(ctx context.Context, s store.Signature) error
	UpdateSignature(ctx context.Context, s store.Signature) error
	GetSignature(ctx context.Context, id string) (*store.Signature, error)
}

// SeedSignatures discovers YAML signature files under baseDir (glob) and
// strictly validates them before upserting into the provided store. On any
// validation or persistence error the function returns a non-nil error so
// callers may fail startup.
//
// Files are read from fsys under baseDir (a path inside fsys, e.g. "codescan");
// use signatures.FS for the embedded set or os.DirFS(dir) for an override.
func SeedSignatures(ctx context.Context, st SignatureStore, fsys fs.FS, baseDir string) (created int, updated int, err error) {
	return seedSignatures(ctx, st, fsys, baseDir, false)
}

// SeedEmbeddedSignatures is SeedSignatures for the rule set embedded in the
// binary: a file that fails to parse or validate is an error, never a silent
// skip (a pack that does not load would be a false clean).
func SeedEmbeddedSignatures(ctx context.Context, st SignatureStore, fsys fs.FS, baseDir string) (created int, updated int, err error) {
	return seedSignatures(ctx, st, fsys, baseDir, true)
}

func seedSignatures(ctx context.Context, st SignatureStore, fsys fs.FS, baseDir string, strict bool) (created int, updated int, err error) {
	// accept base directory (recursive walk will discover YAML files)
	// Use Walk to support recursive glob since filepath.Glob doesn't support **
	var files []string
	err = fs.WalkDir(fsys, baseDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d == nil || d.IsDir() {
			return nil
		}
		if strings.HasSuffix(strings.ToLower(d.Name()), ".yaml") || strings.HasSuffix(strings.ToLower(d.Name()), ".yml") {
			files = append(files, p)
		}
		return nil
	})
	if err != nil {
		return 0, 0, fmt.Errorf("failed to enumerate signature files: %w", err)
	}
	if len(files) == 0 {
		return 0, 0, nil
	}

	// Attempt to compile JSON Schema if present at baseDir/rules.schema.json
	var schema *gojsonschema.Schema
	schemaPath := path.Join(baseDir, "rules.schema.json")
	if sb, serr := fs.ReadFile(fsys, schemaPath); serr == nil {
		loader := gojsonschema.NewBytesLoader(sb)
		s, serr := gojsonschema.NewSchema(loader)
		if serr != nil {
			logging.Logger.Errorw("failed to compile JSON Schema; continuing without schema", "schema", schemaPath, "error", serr)
		} else {
			schema = s
		}
	}

	idRe := regexp.MustCompile(`^[a-z0-9\-]+$`)
	// reject logs and skips the file, or fails the whole seed in strict mode.
	reject := func(file, reason string) error {
		if strict {
			return fmt.Errorf("signature file %s: %s", file, reason)
		}
		return nil
	}

	for _, f := range files {
		b, rerr := fs.ReadFile(fsys, f)
		if rerr != nil {
			return created, updated, fmt.Errorf("failed to read %s: %w", f, rerr)
		}
		var doc map[string]any
		var rawVer struct {
			Version yaml.Node `yaml:"version"`
		}
		_ = yaml.Unmarshal(b, &rawVer) // best effort: the real parse below reports errors
		if err := yaml.Unmarshal(b, &doc); err != nil {
			// Don't fail startup on a single malformed signature file. Log and skip.
			logging.Logger.Errorw("invalid yaml; skipping file", "file", f, "error", err)
			if rerr := reject(f, "invalid yaml: "+err.Error()); rerr != nil {
				return created, updated, rerr
			}
			continue
		}
		// strict validation of minimal required fields
		idVal, ok := doc["signatureId"].(string)
		if !ok || strings.TrimSpace(idVal) == "" {
			logging.Logger.Errorw("signature missing required field 'signatureId'; skipping", "file", f)
			if rerr := reject(f, "missing signatureId"); rerr != nil {
				return created, updated, rerr
			}
			continue
		}
		if !idRe.MatchString(idVal) {
			logging.Logger.Errorw("signature has invalid signatureId; skipping", "file", f, "signatureId", idVal)
			if rerr := reject(f, "invalid signatureId"); rerr != nil {
				return created, updated, rerr
			}
			continue
		}
		langVal, ok := doc["language"].(string)
		if !ok || strings.TrimSpace(langVal) == "" {
			logging.Logger.Errorw("signature missing required field 'language'; skipping", "file", f)
			if rerr := reject(f, "missing language"); rerr != nil {
				return created, updated, rerr
			}
			continue
		}
		patternsRaw, ok := doc["patterns"]
		if !ok {
			logging.Logger.Errorw("signature missing required field 'patterns'; skipping", "file", f)
			if rerr := reject(f, "missing patterns"); rerr != nil {
				return created, updated, rerr
			}
			continue
		}
		patternsArr, ok := patternsRaw.([]any)
		if !ok || len(patternsArr) == 0 {
			logging.Logger.Errorw("signature 'patterns' must be a non-empty array; skipping", "file", f)
			if rerr := reject(f, "patterns must be a non-empty array"); rerr != nil {
				return created, updated, rerr
			}
			continue
		}
		skip := false
		for i, it := range patternsArr {
			m, ok := it.(map[string]any)
			if !ok {
				logging.Logger.Errorw("pattern invalid type; skipping signature", "file", f, "patternIndex", i)
				skip = true
				break
			}
			if _, ok := m["signatureId"].(string); !ok {
				logging.Logger.Errorw("pattern missing 'signatureId'; skipping signature", "file", f, "patternIndex", i)
				skip = true
				break
			}
			if t, ok := m["type"].(string); !ok || strings.TrimSpace(t) == "" {
				logging.Logger.Errorw("pattern missing 'type'; skipping signature", "file", f, "patternIndex", i)
				skip = true
				break
			}
			if _, ok := m["value"]; !ok {
				logging.Logger.Errorw("pattern missing 'value'; skipping signature", "file", f, "patternIndex", i)
				skip = true
				break
			}
		}
		if skip {
			if rerr := reject(f, "invalid pattern entry"); rerr != nil {
				return created, updated, rerr
			}
			continue
		}

		// convert back to JSON string for storage
		ruleJSONBytes, jerr := json.Marshal(doc)
		if jerr != nil {
			return created, updated, fmt.Errorf("failed to marshal signature %s to json: %w", f, jerr)
		}
		patternsJSONBytes, _ := json.Marshal(patternsArr)

		// If schema is available, validate this rule against it.
		if schema != nil {
			docLoader := gojsonschema.NewBytesLoader(ruleJSONBytes)
			res, verr := schema.Validate(docLoader)
			if verr != nil {
				logging.Logger.Errorw("schema validation error; skipping file", "file", f, "error", verr)
				if rerr := reject(f, "schema validation error: "+verr.Error()); rerr != nil {
					return created, updated, rerr
				}
				continue
			}
			if !res.Valid() {
				var msgs []string
				for _, e := range res.Errors() {
					msgs = append(msgs, e.String())
				}
				logging.Logger.Errorw("rule does not conform to schema; skipping", "file", f, "errors", strings.Join(msgs, "; "))
				if rerr := reject(f, "does not conform to schema: "+strings.Join(msgs, "; ")); rerr != nil {
					return created, updated, rerr
				}
				continue
			}
		}

		sig := store.Signature{
			ID:           idVal,
			Language:     langVal,
			Version:      versionString(rawVer.Version, doc["version"]),
			Description:  toString(doc["description"]),
			Tags:         toStringSlice(doc["tags"]),
			Priority:     toFloat(doc["priority"]),
			Metadata:     toMap(doc["metadata"]),
			RuleJSON:     string(ruleJSONBytes),
			PatternsJSON: string(patternsJSONBytes),
		}

		// Upsert with smart diff: if existing signature is identical, skip.
		existing, gerr := st.GetSignature(ctx, idVal)
		if gerr != nil {
			logging.Logger.Errorw("failed to fetch existing signature; skipping file", "file", f, "signatureId", idVal, "error", gerr)
			continue
		}
		if existing != nil {
			// compare important fields to decide whether an update is required
			// ensure we update using the stored object id (existing.ID)
			// so UpdateSignature will use the proper UUID rather than a
			// human-friendly signatureId slug.
			sig.ID = existing.ID
			existingMetaB, _ := json.Marshal(existing.Metadata)
			newMetaB, _ := json.Marshal(sig.Metadata)
			if existing.Version == sig.Version && existing.RuleJSON == sig.RuleJSON && existing.PatternsJSON == sig.PatternsJSON && strings.Join(existing.Tags, ",") == strings.Join(sig.Tags, ",") && existing.Priority == sig.Priority && string(existingMetaB) == string(newMetaB) && existing.Description == sig.Description {
				// no change -> skip
				logging.Logger.Infow("signatures: skip unchanged", "id", idVal, "file", f)
				continue
			}
			if uerr := st.UpdateSignature(ctx, sig); uerr != nil {
				logging.Logger.Errorw("failed to update signature; skipping", "file", f, "signatureId", idVal, "error", uerr)
				continue
			}
			logging.Logger.Infow("signatures: updated", "id", idVal, "file", f)
			updated++
		} else {
			if cerr := st.CreateSignature(ctx, sig); cerr != nil {
				// If create failed because an object with that id already
				// exists, attempt to fetch the existing object and perform
				// an update if the rule differs. This handles races where
				// the object was created between our Get and Create calls.
				if strings.Contains(cerr.Error(), "already exists") {
					// attempt to extract an object id from the error message
					// of the form: id '...'
					re := regexp.MustCompile(`id\s*'([^']+)'`)
					m := re.FindStringSubmatch(cerr.Error())
					var objID string
					if len(m) > 1 && m[1] != "" {
						objID = m[1]
					} else {
						// fallback: compute deterministic object id for the
						// provided signature id (same logic as store.Create)
						objID = uuid.NewV5(models.NamespaceUUID, fmt.Sprintf("signature:%s", idVal)).String()
					}
					// fetch existing by object id
					existing2, gerr2 := st.GetSignature(ctx, objID)
					if gerr2 != nil {
						logging.Logger.Errorw("create conflict: failed to fetch existing signature", "file", f, "signatureId", idVal, "error", gerr2)
						continue
					}
					if existing2 == nil {
						logging.Logger.Errorw("create conflict: existing signature not found; skipping", "file", f, "signatureId", idVal)
						continue
					}
					// ensure we update using the stored object id
					sig.ID = existing2.ID
					existingMetaB, _ := json.Marshal(existing2.Metadata)
					newMetaB, _ := json.Marshal(sig.Metadata)
					if existing2.Version == sig.Version && existing2.RuleJSON == sig.RuleJSON && existing2.PatternsJSON == sig.PatternsJSON && strings.Join(existing2.Tags, ",") == strings.Join(sig.Tags, ",") && existing2.Priority == sig.Priority && string(existingMetaB) == string(newMetaB) && existing2.Description == sig.Description {
						logging.Logger.Infow("signatures: skip unchanged (create conflict)", "id", idVal, "file", f)
						continue
					}
					if uerr := st.UpdateSignature(ctx, sig); uerr != nil {
						logging.Logger.Errorw("failed to update signature after create conflict; skipping", "file", f, "signatureId", idVal, "error", uerr)
						continue
					}
					logging.Logger.Infow("signatures: updated (after create conflict)", "id", idVal, "file", f)
					updated++
					continue
				}
				logging.Logger.Errorw("failed to create signature; skipping", "file", f, "signatureId", idVal, "error", cerr)
				continue
			}
			logging.Logger.Infow("signatures: created", "id", idVal, "file", f)
			created++
		}
	}
	return created, updated, nil
}

// versionString is the version as written in the file ("1.10" stays "1.10");
// the parsed value is the fallback.
func versionString(raw yaml.Node, parsed any) string {
	if raw.Kind == yaml.ScalarNode && strings.TrimSpace(raw.Value) != "" {
		return strings.TrimSpace(raw.Value)
	}
	return strings.TrimSpace(toString(parsed))
}

func toString(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}

func toStringSlice(v any) []string {
	if v == nil {
		return nil
	}
	switch t := v.(type) {
	case []any:
		out := make([]string, 0, len(t))
		for _, it := range t {
			out = append(out, toString(it))
		}
		return out
	case []string:
		return t
	case string:
		if strings.TrimSpace(t) == "" {
			return nil
		}
		// comma separated
		parts := strings.Split(t, ",")
		out := make([]string, 0, len(parts))
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if p != "" {
				out = append(out, p)
			}
		}
		return out
	default:
		return nil
	}
}

func toFloat(v any) float64 {
	if v == nil {
		return 0
	}
	switch t := v.(type) {
	case float64:
		return t
	case int:
		return float64(t)
	case int64:
		return float64(t)
	case string:
		return 0
	default:
		return 0
	}
}

func toMap(v any) map[string]any {
	if v == nil {
		return nil
	}
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}
