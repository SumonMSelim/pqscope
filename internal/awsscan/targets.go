package awsscan

import (
	"context"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/organizations"
	orgtypes "github.com/aws/aws-sdk-go-v2/service/organizations/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// target is one account and the credentials to read it.
type target struct {
	account string
	cfg     aws.Config
}

// listTargets returns the caller's account, or with orgRole set, every active
// account in the organization, reached by assuming orgRole in each one.
func listTargets(ctx context.Context, cfg aws.Config, orgRole string) ([]target, error) {
	stsClient := sts.NewFromConfig(cfg)
	id, err := stsClient.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return nil, fmt.Errorf("get caller identity: %w", err)
	}
	self := aws.ToString(id.Account)
	if orgRole == "" {
		return []target{{account: self, cfg: cfg}}, nil
	}

	caller, err := arn.Parse(aws.ToString(id.Arn))
	if err != nil {
		return nil, fmt.Errorf("parse caller ARN: %w", err)
	}

	var targets []target
	p := organizations.NewListAccountsPaginator(organizations.NewFromConfig(cfg), &organizations.ListAccountsInput{})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("list organization accounts: %w", err)
		}
		for _, a := range page.Accounts {
			if a.State != orgtypes.AccountStateActive {
				continue
			}
			account := aws.ToString(a.Id)
			if account == self {
				targets = append(targets, target{account: account, cfg: cfg})
				continue
			}
			roleARN := fmt.Sprintf("arn:%s:iam::%s:role/%s", caller.Partition, account, orgRole)
			c := cfg.Copy()
			c.Credentials = aws.NewCredentialsCache(stscreds.NewAssumeRoleProvider(stsClient, roleARN,
				func(o *stscreds.AssumeRoleOptions) { o.RoleSessionName = "pqscope" }))
			targets = append(targets, target{account: account, cfg: c})
		}
	}
	return targets, nil
}

// enabledRegions lists the regions enabled in the account.
func enabledRegions(ctx context.Context, cfg aws.Config) ([]string, error) {
	out, err := ec2.NewFromConfig(cfg).DescribeRegions(ctx, &ec2.DescribeRegionsInput{})
	if err != nil {
		return nil, fmt.Errorf("describe regions: %w", err)
	}
	regions := make([]string, 0, len(out.Regions))
	for _, r := range out.Regions {
		regions = append(regions, aws.ToString(r.RegionName))
	}
	return regions, nil
}
