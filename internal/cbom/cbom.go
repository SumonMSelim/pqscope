// Package cbom writes an inventory as a CycloneDX 1.6 Cryptographic Bill of
// Materials (CBOM).
package cbom

import (
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"

	"github.com/SumonMSelim/pqscope/internal/inventory"
)

// Property names. pqscope's own fields are component properties named
// "pqscope:*", and each pqc:* resource tag is "pqscope:tag:<key>".
const (
	propPrefix = "pqscope:"
	tagPrefix  = "pqscope:tag:"
)

// Build turns assets into a CBOM. Each asset becomes a cryptographic-asset
// component.
// shortcut: algorithms are properties, not linked algorithm components; add
// those with algorithmRef when a CBOM consumer needs them.
func Build(assets []inventory.Asset, toolVersion string, now time.Time) *cdx.BOM {
	components := make([]cdx.Component, 0, len(assets))
	for _, a := range assets {
		props := []cdx.Property{
			{Name: propPrefix + "status", Value: string(a.Status)},
			{Name: propPrefix + "algorithm", Value: a.Algorithm},
			{Name: propPrefix + "kind", Value: string(a.Kind)},
			{Name: propPrefix + "purpose", Value: string(a.Purpose)},
			{Name: propPrefix + "account", Value: a.Account},
			{Name: propPrefix + "region", Value: a.Region},
			{Name: propPrefix + "service", Value: a.Service},
			{Name: propPrefix + "detail", Value: a.Detail},
		}
		for _, k := range slices.Sorted(maps.Keys(a.Tags)) {
			props = append(props, cdx.Property{Name: tagPrefix + k, Value: a.Tags[k]})
		}
		components = append(components, cdx.Component{
			BOMRef:           "pqscope:" + a.Account + ":" + a.Region + ":" + a.Service + ":" + a.Resource,
			Type:             cdx.ComponentTypeCryptographicAsset,
			Name:             a.Resource,
			CryptoProperties: cryptoProperties(a),
			Properties:       &props,
		})
	}

	bom := cdx.NewBOM()
	bom.Metadata = &cdx.Metadata{
		Timestamp: now.UTC().Format(time.RFC3339),
		Tools: &cdx.ToolsChoice{Components: &[]cdx.Component{
			{Type: cdx.ComponentTypeApplication, Name: "pqscope", Version: toolVersion},
		}},
	}
	bom.Components = &components
	return bom
}

// Write encodes the CBOM as indented CycloneDX 1.6 JSON.
func Write(w io.Writer, bom *cdx.BOM) error {
	// Encode, not EncodeVersion: cyclonedx-go v0.12.0's version conversion
	// rewrites "cryptographic-asset" components to "application".
	bom.SpecVersion = cdx.SpecVersion1_6
	bom.JSONSchema = "http://cyclonedx.org/schema/bom-1.6.schema.json"
	enc := cdx.NewBOMEncoder(w, cdx.BOMFileFormatJSON)
	enc.SetPretty(true)
	return enc.Encode(bom)
}

// Read loads the assets from a CBOM that pqscope wrote. Components without
// pqscope properties are skipped, so a CBOM merged with other tools' output
// still reads.
func Read(r io.Reader) ([]inventory.Asset, error) {
	var bom cdx.BOM
	if err := cdx.NewBOMDecoder(r, cdx.BOMFileFormatJSON).Decode(&bom); err != nil {
		return nil, fmt.Errorf("decode CBOM: %w", err)
	}
	if bom.Components == nil {
		return nil, nil
	}
	var assets []inventory.Asset
	for _, c := range *bom.Components {
		if c.Properties == nil {
			continue
		}
		a := inventory.Asset{Resource: c.Name}
		for _, p := range *c.Properties {
			if k, ok := strings.CutPrefix(p.Name, tagPrefix); ok {
				if a.Tags == nil {
					a.Tags = map[string]string{}
				}
				a.Tags[k] = p.Value
				continue
			}
			switch p.Name {
			case propPrefix + "status":
				a.Status = inventory.Status(p.Value)
			case propPrefix + "algorithm":
				a.Algorithm = p.Value
			case propPrefix + "kind":
				a.Kind = inventory.Kind(p.Value)
			case propPrefix + "purpose":
				a.Purpose = inventory.Purpose(p.Value)
			case propPrefix + "account":
				a.Account = p.Value
			case propPrefix + "region":
				a.Region = p.Value
			case propPrefix + "service":
				a.Service = p.Value
			case propPrefix + "detail":
				a.Detail = p.Value
			}
		}
		if a.Status != "" {
			assets = append(assets, a)
		}
	}
	return assets, nil
}

func cryptoProperties(a inventory.Asset) *cdx.CryptoProperties {
	switch a.Kind {
	case inventory.KindKey:
		material := cdx.RelatedCryptoMaterialTypePrivateKey
		if a.Status == inventory.StatusNotAffected {
			material = cdx.RelatedCryptoMaterialTypeSecretKey
		}
		return &cdx.CryptoProperties{
			AssetType:                       cdx.CryptoAssetTypeRelatedCryptoMaterial,
			RelatedCryptoMaterialProperties: &cdx.RelatedCryptoMaterialProperties{Type: material, ID: a.Resource},
		}
	case inventory.KindCertificate:
		return &cdx.CryptoProperties{AssetType: cdx.CryptoAssetTypeCertificate}
	case inventory.KindSSHPolicy:
		return &cdx.CryptoProperties{AssetType: cdx.CryptoAssetTypeProtocol,
			ProtocolProperties: &cdx.CryptoProtocolProperties{Type: cdx.CryptoProtocolTypeSSH}}
	default:
		return &cdx.CryptoProperties{AssetType: cdx.CryptoAssetTypeProtocol,
			ProtocolProperties: &cdx.CryptoProtocolProperties{Type: cdx.CryptoProtocolTypeTLS}}
	}
}
