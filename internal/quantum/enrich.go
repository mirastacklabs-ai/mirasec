package quantum

import (
	"fmt"

	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

// CryptoAssetsToComponents converts CryptoAsset objects into CycloneDX component maps
// suitable for insertion into a CycloneDX JSON `components` array.
func CryptoAssetsToComponents(assets []models.CryptoAsset) []map[string]any {
	comps := make([]map[string]any, 0, len(assets))
	for _, a := range assets {
		bomRef := fmt.Sprintf("cryptoasset:scan/%s/asset/%s", a.ScanID.String(), a.ID.String())
		cryptoProps := map[string]any{
			"assetType": a.AssetType,
		}
		if a.Metadata != nil {
			if algProps, ok := a.Metadata["algorithmProperties"]; ok {
				cryptoProps["algorithmProperties"] = algProps
			}
		}

		properties := make([]map[string]any, 0)
		if a.Metadata != nil {
			if qv, ok := a.Metadata["quantum.vulnerable"].(bool); ok {
				properties = append(properties, map[string]any{"name": "quantum.vulnerable", "value": fmt.Sprintf("%v", qv)})
			}
			if rt, ok := a.Metadata["quantum.recommendedTarget"].(string); ok && rt != "" {
				properties = append(properties, map[string]any{"name": "quantum.recommendedTarget", "value": rt})
			}
		}

		comp := map[string]any{
			"type":             "cryptographic-asset",
			"name":             a.Name,
			"bom-ref":          bomRef,
			"cryptoProperties": cryptoProps,
			"properties":       properties,
		}
		comps = append(comps, comp)
	}
	return comps
}

// EnrichEnvelopeWithCrypto attaches cryptographic-asset components to the supplied
// CBOM envelope. It will create the `components` array if not present and append
// the generated components.
func EnrichEnvelopeWithCrypto(env *models.CBOMEnvelope, assets []models.CryptoAsset) {
	comps := CryptoAssetsToComponents(assets)
	if env.CycloneDX == nil {
		env.CycloneDX = make(map[string]any)
	}
	cur, ok := env.CycloneDX["components"]
	if !ok || cur == nil {
		env.CycloneDX["components"] = comps
		return
	}
	if arr, ok := cur.([]any); ok {
		for _, c := range comps {
			arr = append(arr, c)
		}
		env.CycloneDX["components"] = arr
		return
	}
	env.CycloneDX["components"] = comps
}
