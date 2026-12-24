package awsscan

import (
	"cmp"
	"context"
	"errors"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/apigateway"
	"github.com/aws/aws-sdk-go-v2/service/cloudfront"
	elb "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	"github.com/aws/aws-sdk-go-v2/service/transfer"

	"github.com/SumonMSelim/pqscope/internal/inventory"
)

// elbDefaultPolicy is the policy the CLI, CloudFormation and CDK set when none is given.
const elbDefaultPolicy = "ELBSecurityPolicy-2016-08"

type elbAPI interface {
	elb.DescribeLoadBalancersAPIClient
	elb.DescribeListenersAPIClient
}

func collectELB(ctx context.Context, cfg aws.Config) ([]inventory.Asset, error) {
	return elbListeners(ctx, elb.NewFromConfig(cfg))
}

func elbListeners(ctx context.Context, c elbAPI) ([]inventory.Asset, error) {
	var out []inventory.Asset
	lbs := elb.NewDescribeLoadBalancersPaginator(c, &elb.DescribeLoadBalancersInput{})
	for lbs.HasMorePages() {
		page, err := lbs.NextPage(ctx)
		if err != nil {
			return out, fmt.Errorf("describe load balancers: %w", err)
		}
		for _, lb := range page.LoadBalancers {
			ls := elb.NewDescribeListenersPaginator(c, &elb.DescribeListenersInput{LoadBalancerArn: lb.LoadBalancerArn})
			for ls.HasMorePages() {
				lpage, err := ls.NextPage(ctx)
				if err != nil {
					return out, fmt.Errorf("describe listeners for %s: %w", aws.ToString(lb.LoadBalancerName), err)
				}
				for _, l := range lpage.Listeners {
					if l.SslPolicy == nil { // HTTP, TCP and UDP listeners do not terminate TLS
						continue
					}
					policy := aws.ToString(l.SslPolicy)
					detail := fmt.Sprintf("%s %s listener on %s", lb.Type, l.Protocol, aws.ToString(lb.LoadBalancerName))
					if policy == elbDefaultPolicy {
						detail += " (the CLI, CloudFormation and CDK default)"
					}
					out = append(out, inventory.Asset{
						Resource:  aws.ToString(l.ListenerArn),
						Kind:      inventory.KindTLSPolicy,
						Purpose:   inventory.PurposeConfidentiality,
						Algorithm: policy,
						Status:    inventory.TLSPolicy(policy),
						Detail:    detail,
					})
				}
			}
		}
	}
	return out, nil
}

func collectCloudFront(ctx context.Context, cfg aws.Config) ([]inventory.Asset, error) {
	return cloudFrontDistributions(ctx, cloudfront.NewFromConfig(cfg))
}

// cloudFrontDistributions reports each distribution's viewer policy as
// "verify": AWS documents X25519MLKEM768 for TLS 1.3 viewers, but not which
// viewer policies include it, so only a handshake can tell.
func cloudFrontDistributions(ctx context.Context, c cloudfront.ListDistributionsAPIClient) ([]inventory.Asset, error) {
	var out []inventory.Asset
	p := cloudfront.NewListDistributionsPaginator(c, &cloudfront.ListDistributionsInput{})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return out, fmt.Errorf("list distributions: %w", err)
		}
		if page.DistributionList == nil {
			continue
		}
		for _, d := range page.DistributionList.Items {
			policy, detail := "", aws.ToString(d.DomainName)
			if vc := d.ViewerCertificate; vc != nil {
				policy = string(vc.MinimumProtocolVersion)
				if aws.ToBool(vc.CloudFrontDefaultCertificate) {
					detail += ", default *.cloudfront.net certificate"
				}
			}
			out = append(out, inventory.Asset{
				Resource:  aws.ToString(d.ARN),
				Kind:      inventory.KindTLSPolicy,
				Purpose:   inventory.PurposeConfidentiality,
				Algorithm: policy,
				Status:    inventory.StatusVerify,
				Detail:    detail + ", probe a TLS 1.3 handshake to confirm",
			})
		}
	}
	return out, nil
}

type apiGatewayAPI interface {
	apigateway.GetDomainNamesAPIClient
	apigateway.GetRestApisAPIClient
}

func collectAPIGateway(ctx context.Context, cfg aws.Config) ([]inventory.Asset, error) {
	return apiGatewayPolicies(ctx, apigateway.NewFromConfig(cfg), cfg.Region)
}

// apiGatewayPolicies covers REST API custom domains and REST APIs. HTTP and
// WebSocket APIs support only TLS_1_2, so there is no setting to inventory.
func apiGatewayPolicies(ctx context.Context, c apiGatewayAPI, region string) ([]inventory.Asset, error) {
	var out []inventory.Asset
	domains := apigateway.NewGetDomainNamesPaginator(c, &apigateway.GetDomainNamesInput{})
	for domains.HasMorePages() {
		page, err := domains.NextPage(ctx)
		if err != nil {
			return out, fmt.Errorf("get domain names: %w", err)
		}
		for _, d := range page.Items {
			policy := string(d.SecurityPolicy)
			out = append(out, inventory.Asset{
				Resource:  cmp.Or(aws.ToString(d.DomainNameArn), aws.ToString(d.DomainName)),
				Kind:      inventory.KindTLSPolicy,
				Purpose:   inventory.PurposeConfidentiality,
				Algorithm: policy,
				Status:    inventory.TLSPolicy(policy),
				Detail:    "custom domain " + aws.ToString(d.DomainName),
			})
		}
	}
	apis := apigateway.NewGetRestApisPaginator(c, &apigateway.GetRestApisInput{})
	for apis.HasMorePages() {
		page, err := apis.NextPage(ctx)
		if err != nil {
			return out, fmt.Errorf("get rest apis: %w", err)
		}
		for _, a := range page.Items {
			policy := cmp.Or(string(a.SecurityPolicy), "TLS_1_0") // the documented default for REST APIs
			out = append(out, inventory.Asset{
				Resource:  fmt.Sprintf("arn:aws:apigateway:%s::/restapis/%s", region, aws.ToString(a.Id)),
				Kind:      inventory.KindTLSPolicy,
				Purpose:   inventory.PurposeConfidentiality,
				Algorithm: policy,
				Status:    inventory.TLSPolicy(policy),
				Detail:    "REST API " + aws.ToString(a.Name),
			})
		}
	}
	return out, nil
}

type transferAPI interface {
	transfer.ListServersAPIClient
	DescribeServer(context.Context, *transfer.DescribeServerInput, ...func(*transfer.Options)) (*transfer.DescribeServerOutput, error)
	DescribeSecurityPolicy(context.Context, *transfer.DescribeSecurityPolicyInput, ...func(*transfer.Options)) (*transfer.DescribeSecurityPolicyOutput, error)
}

func collectTransfer(ctx context.Context, cfg aws.Config) ([]inventory.Asset, error) {
	return transferServers(ctx, transfer.NewFromConfig(cfg))
}

// transferServers classifies each server by its policy's SSH key exchanges,
// read from DescribeSecurityPolicy, so new policies need no code change.
func transferServers(ctx context.Context, c transferAPI) ([]inventory.Asset, error) {
	var (
		out      []inventory.Asset
		errs     []error
		policies = map[string]inventory.Status{}
	)
	p := transfer.NewListServersPaginator(c, &transfer.ListServersInput{})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return out, fmt.Errorf("list servers: %w", err)
		}
		for _, s := range page.Servers {
			d, err := c.DescribeServer(ctx, &transfer.DescribeServerInput{ServerId: s.ServerId})
			if err != nil {
				errs = append(errs, fmt.Errorf("describe server %s: %w", aws.ToString(s.ServerId), err))
				continue
			}
			name := aws.ToString(d.Server.SecurityPolicyName)
			status, ok := policies[name]
			if !ok {
				sp, err := c.DescribeSecurityPolicy(ctx, &transfer.DescribeSecurityPolicyInput{SecurityPolicyName: &name})
				if err != nil {
					errs = append(errs, fmt.Errorf("describe security policy %s: %w", name, err))
					continue
				}
				status = inventory.SSHKexs(sp.SecurityPolicy.SshKexs)
				policies[name] = status
			}
			out = append(out, inventory.Asset{
				Resource:  aws.ToString(d.Server.Arn),
				Kind:      inventory.KindSSHPolicy,
				Purpose:   inventory.PurposeConfidentiality,
				Algorithm: name,
				Status:    status,
				Detail:    fmt.Sprintf("Transfer Family server, protocols %v", d.Server.Protocols),
			})
		}
	}
	return out, errors.Join(errs...)
}
