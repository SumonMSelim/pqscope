package awsscan

import (
	"context"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	tagging "github.com/aws/aws-sdk-go-v2/service/resourcegroupstaggingapi"

	"github.com/SumonMSelim/pqscope/internal/inventory"
)

// pqcTags returns the pqc:* tags of every tagged resource in one account and
// region, keyed by ARN. GetResources has no prefix filter, so it lists all
// tagged resources and keeps only the pqc:* keys.
func pqcTags(ctx context.Context, c tagging.GetResourcesAPIClient) (map[string]map[string]string, error) {
	out := map[string]map[string]string{}
	p := tagging.NewGetResourcesPaginator(c, &tagging.GetResourcesInput{})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return out, fmt.Errorf("get resources: %w", err)
		}
		for _, r := range page.ResourceTagMappingList {
			for _, t := range r.Tags {
				k := aws.ToString(t.Key)
				if !strings.HasPrefix(k, inventory.TagPrefix) {
					continue
				}
				arn := aws.ToString(r.ResourceARN)
				if out[arn] == nil {
					out[arn] = map[string]string{}
				}
				out[arn][k] = aws.ToString(t.Value)
			}
		}
	}
	return out, nil
}

// attachTags gives each asset its resource's pqc:* tags. A listener has its
// own ARN, but teams tag the load balancer, so a listener without tags takes
// its load balancer's.
func attachTags(assets []inventory.Asset, tags map[string]map[string]string) {
	for i, a := range assets {
		t, ok := tags[a.Resource]
		if !ok {
			if lb, isListener := loadBalancerARN(a.Resource); isListener {
				t = tags[lb]
			}
		}
		assets[i].Tags = t
	}
}

// loadBalancerARN turns ...:listener/app/name/id/listener-id into
// ...:loadbalancer/app/name/id.
func loadBalancerARN(listener string) (string, bool) {
	before, after, ok := strings.Cut(listener, ":listener/")
	if !ok {
		return "", false
	}
	i := strings.LastIndex(after, "/")
	if i < 0 {
		return "", false
	}
	return before + ":loadbalancer/" + after[:i], true
}
