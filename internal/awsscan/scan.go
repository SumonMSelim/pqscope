// Package awsscan discovers cryptographic assets in AWS accounts: KMS keys,
// ACM and Private CA certificates, the TLS and SSH policies on load
// balancers, CloudFront, API Gateway and Transfer Family, and the signing
// keys behind CloudFront signed URLs, IAM Roles Anywhere and Amazon Cognito.
// It only reads.
package awsscan

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws"
	tagging "github.com/aws/aws-sdk-go-v2/service/resourcegroupstaggingapi"

	"github.com/SumonMSelim/pqscope/internal/inventory"
)

// Options controls what Scan covers.
type Options struct {
	Regions     []string // empty: every region enabled in each account
	OrgRole     string   // set: scan every active account in the organization by assuming this role
	Concurrency int      // parallel collectors; values below 1 mean 1
}

// collector reads one service in one account and region.
type collector func(ctx context.Context, cfg aws.Config) ([]inventory.Asset, error)

var regional = map[string]collector{
	"kms":                    collectKMS,
	"acm":                    collectACM,
	"acm-pca":                collectPrivateCA,
	"elasticloadbalancingv2": collectELB,
	"apigateway":             collectAPIGateway,
	"transfer":               collectTransfer,
	"rolesanywhere":          collectRolesAnywhere,
	"cognito-idp":            collectCognito,
}

// globalRegion is where global services such as CloudFront are called.
// shortcut: aws partition only, add a per-partition region for GovCloud and China.
const globalRegion = "us-east-1"

// Scan returns every asset it could read, sorted, and joins one error per
// failed account, region or service, so one denied call does not hide the rest.
func Scan(ctx context.Context, cfg aws.Config, opts Options) ([]inventory.Asset, error) {
	targets, err := listTargets(ctx, cfg, opts.OrgRole)
	if err != nil {
		return nil, err
	}

	var (
		mu     sync.Mutex
		wg     sync.WaitGroup
		assets []inventory.Asset
		tags   = map[string]map[string]string{} // ARN to pqc:* tags; ARNs are unique across accounts
		errs   []error
		sem    = make(chan struct{}, max(1, opts.Concurrency))
	)
	run := func(t target, region, service string, collect collector) {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()

			c := t.cfg.Copy()
			c.Region = region
			found, err := collect(ctx, c)

			mu.Lock()
			defer mu.Unlock()
			for _, a := range found {
				a.Account, a.Region, a.Service = t.account, region, service
				assets = append(assets, a)
			}
			if err != nil {
				errs = append(errs, fmt.Errorf("%s %s %s: %w", t.account, region, service, err))
			}
		})
	}

	fetchTags := func(t target, region string) {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()

			c := t.cfg.Copy()
			c.Region = region
			found, err := pqcTags(ctx, tagging.NewFromConfig(c))

			mu.Lock()
			defer mu.Unlock()
			maps.Copy(tags, found)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s %s tags: %w", t.account, region, err))
			}
		})
	}

	for _, t := range targets {
		regions := opts.Regions
		if len(regions) == 0 {
			if regions, err = enabledRegions(ctx, t.cfg); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", t.account, err))
				continue
			}
		}
		run(t, globalRegion, "cloudfront", collectCloudFront)
		run(t, globalRegion, "cloudfront", collectCloudFrontPublicKeys)
		if !slices.Contains(regions, globalRegion) { // CloudFront's tags live there
			fetchTags(t, globalRegion)
		}
		for _, region := range regions {
			fetchTags(t, region)
			for service, collect := range regional {
				run(t, region, service, collect)
			}
		}
	}
	wg.Wait()
	attachTags(assets, tags)

	slices.SortFunc(assets, func(a, b inventory.Asset) int {
		return cmp.Or(cmp.Compare(a.Account, b.Account), cmp.Compare(a.Region, b.Region),
			cmp.Compare(a.Service, b.Service), cmp.Compare(a.Resource, b.Resource))
	})
	return assets, errors.Join(errs...)
}
