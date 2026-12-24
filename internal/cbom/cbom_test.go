package cbom

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/SumonMSelim/pqscope/internal/inventory"
)

func TestWriteProducesCycloneDX16(t *testing.T) {
	assets := []inventory.Asset{
		{Account: "111122223333", Region: "eu-west-1", Service: "kms", Resource: "arn:key/1",
			Kind: inventory.KindKey, Algorithm: "RSA_2048", Status: inventory.StatusVulnerable},
		{Account: "111122223333", Region: "eu-west-1", Service: "transfer", Resource: "arn:server/1",
			Kind: inventory.KindSSHPolicy, Algorithm: "TransferSecurityPolicy-2025-03", Status: inventory.StatusPQHybrid},
	}
	var buf bytes.Buffer
	if err := Write(&buf, Build(assets, "test", time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC))); err != nil {
		t.Fatal(err)
	}

	var doc struct {
		Schema      string `json:"$schema"`
		BOMFormat   string `json:"bomFormat"`
		SpecVersion string `json:"specVersion"`
		Components  []struct {
			Type             string `json:"type"`
			CryptoProperties struct {
				AssetType          string `json:"assetType"`
				ProtocolProperties struct {
					Type string `json:"type"`
				} `json:"protocolProperties"`
			} `json:"cryptoProperties"`
			Properties []struct{ Name, Value string } `json:"properties"`
		} `json:"components"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.BOMFormat != "CycloneDX" || doc.SpecVersion != "1.6" || doc.Schema != "http://cyclonedx.org/schema/bom-1.6.schema.json" {
		t.Errorf("format %q version %q schema %q, want CycloneDX 1.6", doc.BOMFormat, doc.SpecVersion, doc.Schema)
	}
	if len(doc.Components) != 2 {
		t.Fatalf("got %d components, want 2", len(doc.Components))
	}
	key, ssh := doc.Components[0], doc.Components[1]
	if key.Type != "cryptographic-asset" || key.CryptoProperties.AssetType != "related-crypto-material" {
		t.Errorf("key component = %+v", key)
	}
	if ssh.CryptoProperties.ProtocolProperties.Type != "ssh" {
		t.Errorf("ssh protocol type = %q", ssh.CryptoProperties.ProtocolProperties.Type)
	}
	if key.Properties[0].Name != "pqscope:status" || key.Properties[0].Value != "vulnerable" {
		t.Errorf("first property = %+v", key.Properties[0])
	}
}

func TestReadReturnsWhatBuildWrote(t *testing.T) {
	want := []inventory.Asset{
		{Account: "111122223333", Region: "eu-west-1", Service: "kms", Resource: "arn:key/a",
			Kind: inventory.KindKey, Purpose: inventory.PurposeConfidentiality, Algorithm: "RSA_2048",
			Status: inventory.StatusVulnerable, Detail: "CUSTOMER managed, ENCRYPT_DECRYPT, Enabled",
			Tags: map[string]string{"pqc:owner": "archive", "pqc:shelf-life": "25"}},
		{Account: "111122223333", Region: "us-east-1", Service: "cloudfront", Resource: "arn:dist/b",
			Kind: inventory.KindTLSPolicy, Purpose: inventory.PurposeConfidentiality, Algorithm: "TLSv1.2_2021",
			Status: inventory.StatusVerify},
	}
	var buf bytes.Buffer
	if err := Write(&buf, Build(want, "test", time.Now())); err != nil {
		t.Fatal(err)
	}
	got, err := Read(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Read = %+v\nwant   %+v", got, want)
	}
}
