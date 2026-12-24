package awsscan

import (
	"context"
	"errors"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/acm"
	acmtypes "github.com/aws/aws-sdk-go-v2/service/acm/types"
	"github.com/aws/aws-sdk-go-v2/service/acmpca"
	pcatypes "github.com/aws/aws-sdk-go-v2/service/acmpca/types"
	"github.com/aws/aws-sdk-go-v2/service/kms"

	"github.com/SumonMSelim/pqscope/internal/inventory"
)

type kmsAPI interface {
	kms.ListKeysAPIClient
	DescribeKey(context.Context, *kms.DescribeKeyInput, ...func(*kms.Options)) (*kms.DescribeKeyOutput, error)
}

func collectKMS(ctx context.Context, cfg aws.Config) ([]inventory.Asset, error) {
	return kmsKeys(ctx, kms.NewFromConfig(cfg))
}

func kmsKeys(ctx context.Context, c kmsAPI) ([]inventory.Asset, error) {
	var (
		out  []inventory.Asset
		errs []error
	)
	p := kms.NewListKeysPaginator(c, &kms.ListKeysInput{})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return out, fmt.Errorf("list keys: %w", err)
		}
		for _, k := range page.Keys {
			d, err := c.DescribeKey(ctx, &kms.DescribeKeyInput{KeyId: k.KeyArn})
			if err != nil {
				// A key policy can deny DescribeKey for one key: keep going.
				errs = append(errs, fmt.Errorf("describe key %s: %w", aws.ToString(k.KeyArn), err))
				continue
			}
			m := d.KeyMetadata
			spec := string(m.KeySpec)
			out = append(out, inventory.Asset{
				Resource:  aws.ToString(m.Arn),
				Kind:      inventory.KindKey,
				Purpose:   inventory.KMSKeyUsage(string(m.KeyUsage)),
				Algorithm: spec,
				Status:    inventory.KMSKeySpec(spec),
				Detail:    fmt.Sprintf("%s managed, %s, %s", m.KeyManager, m.KeyUsage, m.KeyState),
			})
		}
	}
	return out, errors.Join(errs...)
}

func collectACM(ctx context.Context, cfg aws.Config) ([]inventory.Asset, error) {
	return acmCertificates(ctx, acm.NewFromConfig(cfg))
}

func acmCertificates(ctx context.Context, c acm.ListCertificatesAPIClient) ([]inventory.Asset, error) {
	// ListCertificates returns only RSA_1024 and RSA_2048 certificates unless asked for every key type.
	in := &acm.ListCertificatesInput{Includes: &acmtypes.Filters{KeyTypes: acmtypes.KeyAlgorithm("").Values()}}
	var out []inventory.Asset
	p := acm.NewListCertificatesPaginator(c, in)
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return out, fmt.Errorf("list certificates: %w", err)
		}
		for _, s := range page.CertificateSummaryList {
			// A failed or timed-out request never produced a certificate, so nothing uses its key.
			if s.Status == acmtypes.CertificateStatusFailed || s.Status == acmtypes.CertificateStatusValidationTimedOut {
				continue
			}
			alg := string(s.KeyAlgorithm)
			detail := fmt.Sprintf("%s, %s", aws.ToString(s.DomainName), s.Status)
			if s.NotAfter != nil {
				detail += ", expires " + s.NotAfter.Format("2006-01-02")
			}
			out = append(out, inventory.Asset{
				Resource:  aws.ToString(s.CertificateArn),
				Kind:      inventory.KindCertificate,
				Purpose:   inventory.PurposeAuthenticity,
				Algorithm: alg,
				Status:    inventory.CertKeyAlgorithm(alg),
				Detail:    detail,
			})
		}
	}
	return out, nil
}

func collectPrivateCA(ctx context.Context, cfg aws.Config) ([]inventory.Asset, error) {
	return privateCAs(ctx, acmpca.NewFromConfig(cfg))
}

func privateCAs(ctx context.Context, c acmpca.ListCertificateAuthoritiesAPIClient) ([]inventory.Asset, error) {
	var out []inventory.Asset
	p := acmpca.NewListCertificateAuthoritiesPaginator(c, &acmpca.ListCertificateAuthoritiesInput{})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return out, fmt.Errorf("list certificate authorities: %w", err)
		}
		for _, ca := range page.CertificateAuthorities {
			if ca.Status == pcatypes.CertificateAuthorityStatusDeleted || ca.CertificateAuthorityConfiguration == nil {
				continue
			}
			conf := ca.CertificateAuthorityConfiguration
			alg := string(conf.KeyAlgorithm)
			detail := fmt.Sprintf("%s CA, %s, signs with %s", ca.Type, ca.Status, conf.SigningAlgorithm)
			if ca.NotAfter != nil {
				detail += ", expires " + ca.NotAfter.Format("2006-01-02")
			}
			out = append(out, inventory.Asset{
				Resource:  aws.ToString(ca.Arn),
				Kind:      inventory.KindCertificate,
				Purpose:   inventory.PurposeAuthenticity,
				Algorithm: alg,
				Status:    inventory.CertKeyAlgorithm(alg),
				Detail:    detail,
			})
		}
	}
	return out, nil
}
