package cbom

import (
	"fmt"
	"sort"
	"strings"

	uuid "github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

// siteRef is one place an asset was seen, with the name as written there.
type siteRef struct {
	file         string
	line, offset int
	snippet      string
	name         string
}

func (a siteRef) less(b siteRef) bool {
	if a.file != b.file {
		return a.file < b.file
	}
	if a.line != b.line {
		return a.line < b.line
	}
	if a.offset != b.offset {
		return a.offset < b.offset
	}
	return a.name < b.name
}

// sourceComponents builds the CycloneDX components of a source scan from its
// crypto assets: one component per (assetType, algorithm name), carrying every
// site as an evidence occurrence (location, line, offset, additionalContext).
// Library assets become "library" components, everything else
// "cryptographic-asset". The result is sorted by (type, name) and does not
// depend on the order of assets.
func sourceComponents(scanID uuid.UUID, repoURL string, assets []models.CryptoAsset) []map[string]any {
	type group struct {
		assetType string
		langs     map[string]bool
		sites     []siteRef
	}
	groups := map[string]*group{}
	for _, a := range assets {
		key := a.AssetType + "\x00" + strings.ToUpper(a.Name)
		g := groups[key]
		if g == nil {
			g = &group{assetType: a.AssetType, langs: map[string]bool{}}
			groups[key] = g
		}
		if a.Language != "" {
			g.langs[a.Language] = true
		}
		name, _ := a.Metadata["detectedName"].(string)
		if name == "" {
			name = a.Name
		}
		if len(a.Evidence) == 0 {
			g.sites = append(g.sites, siteRef{name: name})
		}
		for _, ev := range a.Evidence {
			g.sites = append(g.sites, siteRef{ev.File, ev.LineStart, ev.Offset, ev.Snippet, name})
		}
	}

	out := make([]map[string]any, 0, len(groups))
	for _, g := range groups {
		sort.Slice(g.sites, func(i, j int) bool { return g.sites[i].less(g.sites[j]) })
		name := g.sites[0].name
		typ := "cryptographic-asset"
		if g.assetType == "library" {
			typ = "library"
		}
		comp := map[string]any{"type": typ, "name": name}
		ref := uuid.NewV5(models.NamespaceUUID, fmt.Sprintf("%s|%s|source|%s|%s|%s", scanID, repoURL, typ, g.assetType, strings.ToUpper(name)))
		comp["bom-ref"] = ref.String()
		if g.assetType == "algorithm" {
			if cp := canonicalizeAlgorithm(name, nil); len(cp) > 0 {
				comp["cryptoProperties"] = cp
			}
		}
		if len(g.langs) > 0 {
			langs := make([]string, 0, len(g.langs))
			for l := range g.langs {
				langs = append(langs, l)
			}
			sort.Strings(langs)
			comp["properties"] = []map[string]any{{"name": "mirasec:language", "value": strings.Join(langs, ",")}}
		}
		var occs []map[string]any
		for _, s := range g.sites {
			if s.file == "" {
				continue
			}
			o := map[string]any{"location": s.file, "line": s.line, "offset": s.offset}
			if s.snippet != "" {
				o["additionalContext"] = s.snippet
			}
			occs = append(occs, o)
		}
		if len(occs) > 0 {
			comp["evidence"] = map[string]any{"occurrences": occs}
		}
		out = append(out, comp)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i]["type"] != out[j]["type"] {
			return out[i]["type"].(string) < out[j]["type"].(string)
		}
		ni, nj := out[i]["name"].(string), out[j]["name"].(string)
		if ni != nj {
			return ni < nj
		}
		return out[i]["bom-ref"].(string) < out[j]["bom-ref"].(string)
	})
	return out
}
