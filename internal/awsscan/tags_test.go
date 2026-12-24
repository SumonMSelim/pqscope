package awsscan

import (
	"context"
	"maps"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	tagging "github.com/aws/aws-sdk-go-v2/service/resourcegroupstaggingapi"
	taggingtypes "github.com/aws/aws-sdk-go-v2/service/resourcegroupstaggingapi/types"

	"github.com/SumonMSelim/pqscope/internal/inventory"
)

type fakeTagging struct{ calls int }

func (f *fakeTagging) GetResources(_ context.Context, in *tagging.GetResourcesInput, _ ...func(*tagging.Options)) (*tagging.GetResourcesOutput, error) {
	f.calls++
	tag := func(k, v string) taggingtypes.Tag { return taggingtypes.Tag{Key: aws.String(k), Value: aws.String(v)} }
	if in.PaginationToken == nil {
		return &tagging.GetResourcesOutput{PaginationToken: aws.String("next"), ResourceTagMappingList: []taggingtypes.ResourceTagMapping{
			{ResourceARN: aws.String("arn:key/a"), Tags: []taggingtypes.Tag{tag("pqc:shelf-life", "25"), tag("Name", "secret-ish")}},
			{ResourceARN: aws.String("arn:bucket/unrelated"), Tags: []taggingtypes.Tag{tag("team", "x")}},
		}}, nil
	}
	return &tagging.GetResourcesOutput{PaginationToken: aws.String(""), ResourceTagMappingList: []taggingtypes.ResourceTagMapping{
		{ResourceARN: aws.String("arn:cert/b"), Tags: []taggingtypes.Tag{tag("pqc:owner", "payments")}},
	}}, nil
}

func TestPQCTagsKeepsOnlyPQCKeysAcrossPages(t *testing.T) {
	f := &fakeTagging{}
	got, err := pqcTags(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]map[string]string{
		"arn:key/a":  {"pqc:shelf-life": "25"},
		"arn:cert/b": {"pqc:owner": "payments"},
	}
	if f.calls != 2 || !maps.EqualFunc(got, want, maps.Equal) {
		t.Errorf("calls = %d, tags = %v, want 2 calls and %v", f.calls, got, want)
	}
}

func TestAttachTagsFallsBackToLoadBalancer(t *testing.T) {
	const (
		lb       = "arn:aws:elasticloadbalancing:eu-west-1:111122223333:loadbalancer/app/web/abc"
		listener = "arn:aws:elasticloadbalancing:eu-west-1:111122223333:listener/app/web/abc/def"
		tagged   = "arn:aws:elasticloadbalancing:eu-west-1:111122223333:listener/app/web/abc/own"
	)
	assets := []inventory.Asset{{Resource: listener}, {Resource: tagged}, {Resource: "arn:key/none"}}
	attachTags(assets, map[string]map[string]string{
		lb:     {"pqc:owner": "web"},
		tagged: {"pqc:owner": "listener-team"},
	})
	if got := assets[0].Tags["pqc:owner"]; got != "web" {
		t.Errorf("listener without tags got owner %q, want the load balancer's", got)
	}
	if got := assets[1].Tags["pqc:owner"]; got != "listener-team" {
		t.Errorf("listener with its own tags got owner %q", got)
	}
	if assets[2].Tags != nil {
		t.Errorf("untagged asset got tags %v", assets[2].Tags)
	}
}
