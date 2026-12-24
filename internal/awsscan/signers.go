package awsscan

import (
	"context"
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/acmpca"
	"github.com/aws/aws-sdk-go-v2/service/cloudfront"
	cognito "github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider"
	"github.com/aws/aws-sdk-go-v2/service/rolesanywhere"
	ratypes "github.com/aws/aws-sdk-go-v2/service/rolesanywhere/types"

	"github.com/SumonMSelim/pqscope/internal/inventory"
)

// keyAlgorithm names a public key the way ACM and Private CA do (RSA_2048,
// EC_prime256v1, ML_DSA_65), so inventory.CertKeyAlgorithm can classify it.
func keyAlgorithm(pub any) string {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA_%d", k.N.BitLen())
	case *ecdsa.PublicKey:
		switch k.Curve.Params().Name {
		case "P-256":
			return "EC_prime256v1"
		case "P-384":
			return "EC_secp384r1"
		case "P-521":
			return "EC_secp521r1"
		}
	case *mldsa.PublicKey:
		switch k.Parameters() {
		case mldsa.MLDSA44():
			return "ML_DSA_44"
		case mldsa.MLDSA65():
			return "ML_DSA_65"
		case mldsa.MLDSA87():
			return "ML_DSA_87"
		}
	}
	return fmt.Sprintf("%T", pub)
}

// pemKeyAlgorithm reads the first PUBLIC KEY or CERTIFICATE block.
func pemKeyAlgorithm(data string) (string, error) {
	block, _ := pem.Decode([]byte(data))
	if block == nil {
		return "", errors.New("no PEM block")
	}
	switch block.Type {
	case "PUBLIC KEY":
		pub, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return "", err
		}
		return keyAlgorithm(pub), nil
	case "CERTIFICATE":
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return "", err
		}
		return keyAlgorithm(cert.PublicKey), nil
	}
	return "", fmt.Errorf("unexpected PEM block %q", block.Type)
}

func collectCloudFrontPublicKeys(ctx context.Context, cfg aws.Config) ([]inventory.Asset, error) {
	return cloudFrontPublicKeys(ctx, cloudfront.NewFromConfig(cfg))
}

// cloudFrontPublicKeys reports the keys that verify signed URLs and signed
// cookies. AWS documents RSA 2048 or ECDSA 256 only.
func cloudFrontPublicKeys(ctx context.Context, c cloudfront.ListPublicKeysAPIClient) ([]inventory.Asset, error) {
	var out []inventory.Asset
	p := cloudfront.NewListPublicKeysPaginator(c, &cloudfront.ListPublicKeysInput{})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return out, fmt.Errorf("list public keys: %w", err)
		}
		if page.PublicKeyList == nil {
			continue
		}
		for _, k := range page.PublicKeyList.Items {
			alg, err := pemKeyAlgorithm(aws.ToString(k.EncodedKey))
			status := inventory.CertKeyAlgorithm(alg)
			if err != nil {
				alg, status = "unknown", inventory.StatusVerify
			}
			out = append(out, inventory.Asset{
				// Public keys have no ARN; the ID is unique in the account.
				Resource:  "cloudfront:public-key/" + aws.ToString(k.Id),
				Kind:      inventory.KindKey,
				Purpose:   inventory.PurposeAuthenticity,
				Algorithm: alg,
				Status:    status,
				Detail:    aws.ToString(k.Name) + ", verifies signed URLs and cookies",
			})
		}
	}
	return out, nil
}

type rolesAnywhereAPI interface {
	rolesanywhere.ListTrustAnchorsAPIClient
}

type pcaDescriber interface {
	DescribeCertificateAuthority(context.Context, *acmpca.DescribeCertificateAuthorityInput, ...func(*acmpca.Options)) (*acmpca.DescribeCertificateAuthorityOutput, error)
}

func collectRolesAnywhere(ctx context.Context, cfg aws.Config) ([]inventory.Asset, error) {
	return trustAnchors(ctx, rolesanywhere.NewFromConfig(cfg), acmpca.NewFromConfig(cfg))
}

// trustAnchors reports each IAM Roles Anywhere trust anchor by its CA key:
// parsed from the uploaded certificate, or looked up in AWS Private CA.
func trustAnchors(ctx context.Context, c rolesAnywhereAPI, pca pcaDescriber) ([]inventory.Asset, error) {
	var (
		out  []inventory.Asset
		errs []error
	)
	p := rolesanywhere.NewListTrustAnchorsPaginator(c, &rolesanywhere.ListTrustAnchorsInput{})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return out, fmt.Errorf("list trust anchors: %w", err)
		}
		for _, ta := range page.TrustAnchors {
			alg, source := "unknown", "no source"
			if ta.Source != nil {
				switch d := ta.Source.SourceData.(type) {
				case *ratypes.SourceDataMemberX509CertificateData:
					source = "certificate bundle"
					if a, err := pemKeyAlgorithm(d.Value); err == nil {
						alg = a
					} else {
						errs = append(errs, fmt.Errorf("trust anchor %s: %w", aws.ToString(ta.TrustAnchorArn), err))
					}
				case *ratypes.SourceDataMemberAcmPcaArn:
					source = "Private CA " + d.Value
					// The CA may be in another account: keep going if this fails.
					if ca, err := pca.DescribeCertificateAuthority(ctx, &acmpca.DescribeCertificateAuthorityInput{CertificateAuthorityArn: aws.String(d.Value)}); err == nil &&
						ca.CertificateAuthority != nil && ca.CertificateAuthority.CertificateAuthorityConfiguration != nil {
						alg = string(ca.CertificateAuthority.CertificateAuthorityConfiguration.KeyAlgorithm)
					} else if err != nil {
						errs = append(errs, fmt.Errorf("trust anchor %s: describe CA: %w", aws.ToString(ta.TrustAnchorArn), err))
					}
				}
			}
			status := inventory.CertKeyAlgorithm(alg) // "unknown" classifies as verify
			state := "disabled"
			if aws.ToBool(ta.Enabled) {
				state = "enabled"
			}
			out = append(out, inventory.Asset{
				Resource:  aws.ToString(ta.TrustAnchorArn),
				Kind:      inventory.KindCertificate,
				Purpose:   inventory.PurposeAuthenticity,
				Algorithm: alg,
				Status:    status,
				Detail:    fmt.Sprintf("%s, %s, %s", aws.ToString(ta.Name), source, state),
			})
		}
	}
	return out, errors.Join(errs...)
}

type cognitoAPI interface {
	cognito.ListUserPoolsAPIClient
	DescribeUserPool(context.Context, *cognito.DescribeUserPoolInput, ...func(*cognito.Options)) (*cognito.DescribeUserPoolOutput, error)
}

func collectCognito(ctx context.Context, cfg aws.Config) ([]inventory.Asset, error) {
	return cognitoUserPools(ctx, cognito.NewFromConfig(cfg))
}

// cognitoUserPools reports every user pool as vulnerable: AWS documents that
// Amazon Cognito signs tokens with RS256 and offers no other algorithm.
func cognitoUserPools(ctx context.Context, c cognitoAPI) ([]inventory.Asset, error) {
	var (
		out  []inventory.Asset
		errs []error
	)
	p := cognito.NewListUserPoolsPaginator(c, &cognito.ListUserPoolsInput{MaxResults: aws.Int32(60)})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return out, fmt.Errorf("list user pools: %w", err)
		}
		for _, up := range page.UserPools {
			// ListUserPools has no ARN, and tags are matched by ARN.
			d, err := c.DescribeUserPool(ctx, &cognito.DescribeUserPoolInput{UserPoolId: up.Id})
			if err != nil {
				errs = append(errs, fmt.Errorf("describe user pool %s: %w", aws.ToString(up.Id), err))
				continue
			}
			if d.UserPool == nil {
				continue
			}
			out = append(out, inventory.Asset{
				Resource:  aws.ToString(d.UserPool.Arn),
				Kind:      inventory.KindKey,
				Purpose:   inventory.PurposeAuthenticity,
				Algorithm: "RS256",
				Status:    inventory.StatusVulnerable,
				Detail:    aws.ToString(up.Name) + ", signs ID and access tokens",
			})
		}
	}
	return out, errors.Join(errs...)
}
