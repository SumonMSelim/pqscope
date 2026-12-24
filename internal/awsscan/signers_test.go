package awsscan

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/acmpca"
	pcatypes "github.com/aws/aws-sdk-go-v2/service/acmpca/types"
	"github.com/aws/aws-sdk-go-v2/service/cloudfront"
	cftypes "github.com/aws/aws-sdk-go-v2/service/cloudfront/types"
	cognito "github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider"
	cogtypes "github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider/types"
	"github.com/aws/aws-sdk-go-v2/service/rolesanywhere"
	ratypes "github.com/aws/aws-sdk-go-v2/service/rolesanywhere/types"

	"github.com/SumonMSelim/pqscope/internal/inventory"
)

func publicKeyPEM(t *testing.T, pub crypto.PublicKey) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func selfSignedPEM(t *testing.T, key crypto.Signer) string {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test root"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestPEMKeyAlgorithm(t *testing.T) {
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	ml65, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	ml87, _ := mldsa.GenerateKey(mldsa.MLDSA87())

	tests := map[string]struct {
		pem  string
		want string
	}{
		"RSA public key":        {publicKeyPEM(t, rsaKey.Public()), "RSA_2048"},
		"P-256 public key":      {publicKeyPEM(t, p256.Public()), "EC_prime256v1"},
		"P-384 certificate":     {selfSignedPEM(t, p384), "EC_secp384r1"},
		"ML-DSA-65 key":         {publicKeyPEM(t, ml65.Public()), "ML_DSA_65"},
		"ML-DSA-87 certificate": {selfSignedPEM(t, ml87), "ML_DSA_87"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			got, err := pemKeyAlgorithm(tc.pem)
			if err != nil || got != tc.want {
				t.Fatalf("got %q, %v; want %q", got, err, tc.want)
			}
		})
	}
	if _, err := pemKeyAlgorithm("not pem"); err == nil {
		t.Error("want an error for input with no PEM block")
	}
}

type fakeCFKeys struct{ items []cftypes.PublicKeySummary }

func (f fakeCFKeys) ListPublicKeys(context.Context, *cloudfront.ListPublicKeysInput, ...func(*cloudfront.Options)) (*cloudfront.ListPublicKeysOutput, error) {
	return &cloudfront.ListPublicKeysOutput{PublicKeyList: &cftypes.PublicKeyList{Items: f.items}}, nil
}

func TestCloudFrontPublicKeys(t *testing.T) {
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	got, err := cloudFrontPublicKeys(context.Background(), fakeCFKeys{items: []cftypes.PublicKeySummary{
		{Id: aws.String("K1"), Name: aws.String("media"), EncodedKey: aws.String(publicKeyPEM(t, p256.Public()))},
		{Id: aws.String("K2"), Name: aws.String("broken"), EncodedKey: aws.String("garbage")},
	}})
	if err != nil || len(got) != 2 {
		t.Fatalf("got %d assets, %v", len(got), err)
	}
	if got[0].Resource != "cloudfront:public-key/K1" || got[0].Algorithm != "EC_prime256v1" || got[0].Status != inventory.StatusVulnerable || got[0].Purpose != inventory.PurposeAuthenticity {
		t.Errorf("EC key: %+v", got[0])
	}
	if got[1].Status != inventory.StatusVerify {
		t.Errorf("unparseable key should need verifying, got %s", got[1].Status)
	}
}

type fakeRA struct{ anchors []ratypes.TrustAnchorDetail }

func (f fakeRA) ListTrustAnchors(context.Context, *rolesanywhere.ListTrustAnchorsInput, ...func(*rolesanywhere.Options)) (*rolesanywhere.ListTrustAnchorsOutput, error) {
	return &rolesanywhere.ListTrustAnchorsOutput{TrustAnchors: f.anchors}, nil
}

type fakePCA map[string]pcatypes.KeyAlgorithm

func (f fakePCA) DescribeCertificateAuthority(_ context.Context, in *acmpca.DescribeCertificateAuthorityInput, _ ...func(*acmpca.Options)) (*acmpca.DescribeCertificateAuthorityOutput, error) {
	alg, ok := f[aws.ToString(in.CertificateAuthorityArn)]
	if !ok {
		return nil, errors.New("AccessDenied")
	}
	return &acmpca.DescribeCertificateAuthorityOutput{CertificateAuthority: &pcatypes.CertificateAuthority{
		CertificateAuthorityConfiguration: &pcatypes.CertificateAuthorityConfiguration{KeyAlgorithm: alg},
	}}, nil
}

func TestTrustAnchors(t *testing.T) {
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	anchor := func(arn string, d ratypes.SourceData) ratypes.TrustAnchorDetail {
		return ratypes.TrustAnchorDetail{TrustAnchorArn: aws.String(arn), Name: aws.String(arn), Enabled: aws.Bool(true), Source: &ratypes.Source{SourceData: d}}
	}
	got, err := trustAnchors(context.Background(), fakeRA{anchors: []ratypes.TrustAnchorDetail{
		anchor("bundle", &ratypes.SourceDataMemberX509CertificateData{Value: selfSignedPEM(t, p256)}),
		anchor("pca", &ratypes.SourceDataMemberAcmPcaArn{Value: "ca-mldsa"}),
		anchor("other-account", &ratypes.SourceDataMemberAcmPcaArn{Value: "ca-denied"}),
	}}, fakePCA{"ca-mldsa": pcatypes.KeyAlgorithmMlDsa65})

	if len(got) != 3 {
		t.Fatalf("got %d assets, want 3: one denied CA must not hide the others", len(got))
	}
	want := map[string]inventory.Status{"bundle": inventory.StatusVulnerable, "pca": inventory.StatusPQ, "other-account": inventory.StatusVerify}
	for _, a := range got {
		if a.Status != want[a.Resource] {
			t.Errorf("%s: got %s, want %s", a.Resource, a.Status, want[a.Resource])
		}
	}
	if err == nil {
		t.Error("want the denied DescribeCertificateAuthority reported")
	}
}

type fakeCognito struct{}

func (fakeCognito) ListUserPools(context.Context, *cognito.ListUserPoolsInput, ...func(*cognito.Options)) (*cognito.ListUserPoolsOutput, error) {
	return &cognito.ListUserPoolsOutput{UserPools: []cogtypes.UserPoolDescriptionType{
		{Id: aws.String("eu-west-1_ok"), Name: aws.String("customers")},
		{Id: aws.String("eu-west-1_denied"), Name: aws.String("staff")},
	}}, nil
}

func (fakeCognito) DescribeUserPool(_ context.Context, in *cognito.DescribeUserPoolInput, _ ...func(*cognito.Options)) (*cognito.DescribeUserPoolOutput, error) {
	if aws.ToString(in.UserPoolId) == "eu-west-1_denied" {
		return nil, errors.New("AccessDenied")
	}
	return &cognito.DescribeUserPoolOutput{UserPool: &cogtypes.UserPoolType{Arn: aws.String("arn:aws:cognito-idp:eu-west-1:111122223333:userpool/" + aws.ToString(in.UserPoolId))}}, nil
}

func TestCognitoUserPools(t *testing.T) {
	got, err := cognitoUserPools(context.Background(), fakeCognito{})
	if len(got) != 1 || err == nil {
		t.Fatalf("got %d assets, %v; want 1 asset and the denied pool reported", len(got), err)
	}
	if got[0].Algorithm != "RS256" || got[0].Status != inventory.StatusVulnerable || got[0].Resource != "arn:aws:cognito-idp:eu-west-1:111122223333:userpool/eu-west-1_ok" {
		t.Errorf("got %+v", got[0])
	}
}
