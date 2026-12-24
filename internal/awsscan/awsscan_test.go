package awsscan

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/acm"
	acmtypes "github.com/aws/aws-sdk-go-v2/service/acm/types"
	elb "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	elbtypes "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2/types"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/aws-sdk-go-v2/service/transfer"
	transfertypes "github.com/aws/aws-sdk-go-v2/service/transfer/types"

	"github.com/SumonMSelim/pqscope/internal/inventory"
)

type fakeACM struct{ got *acm.ListCertificatesInput }

func (f *fakeACM) ListCertificates(_ context.Context, in *acm.ListCertificatesInput, _ ...func(*acm.Options)) (*acm.ListCertificatesOutput, error) {
	f.got = in
	return &acm.ListCertificatesOutput{CertificateSummaryList: []acmtypes.CertificateSummary{
		{CertificateArn: aws.String("arn:cert/ec"), DomainName: aws.String("example.com"), KeyAlgorithm: acmtypes.KeyAlgorithmEcPrime256v1, Status: acmtypes.CertificateStatusIssued},
		{CertificateArn: aws.String("arn:cert/failed"), DomainName: aws.String("pq.example.com"), KeyAlgorithm: acmtypes.KeyAlgorithmEcPrime256v1, Status: acmtypes.CertificateStatusFailed},
		{CertificateArn: aws.String("arn:cert/timeout"), DomainName: aws.String("old.example.com"), KeyAlgorithm: acmtypes.KeyAlgorithmRsa2048, Status: acmtypes.CertificateStatusValidationTimedOut},
	}}, nil
}

func TestACMAsksForEveryKeyType(t *testing.T) {
	f := &fakeACM{}
	got, err := acmCertificates(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	// Without the filter, ACM hides every certificate that is not RSA_1024 or RSA_2048.
	types := f.got.Includes.KeyTypes
	if !slices.Contains(types, acmtypes.KeyAlgorithmEcPrime256v1) || !slices.Contains(types, acmtypes.KeyAlgorithmRsa4096) {
		t.Errorf("KeyTypes filter = %v, want every key algorithm", types)
	}
	// Failed and timed-out requests never issued a certificate, so they are skipped.
	if len(got) != 1 || got[0].Resource != "arn:cert/ec" || got[0].Status != inventory.StatusVulnerable || got[0].Algorithm != "EC_prime256v1" {
		t.Errorf("assets = %+v", got)
	}
}

type fakeELB struct{}

func (fakeELB) DescribeLoadBalancers(context.Context, *elb.DescribeLoadBalancersInput, ...func(*elb.Options)) (*elb.DescribeLoadBalancersOutput, error) {
	return &elb.DescribeLoadBalancersOutput{LoadBalancers: []elbtypes.LoadBalancer{
		{LoadBalancerArn: aws.String("arn:lb/web"), LoadBalancerName: aws.String("web"), Type: elbtypes.LoadBalancerTypeEnumApplication},
	}}, nil
}

func (fakeELB) DescribeListeners(context.Context, *elb.DescribeListenersInput, ...func(*elb.Options)) (*elb.DescribeListenersOutput, error) {
	return &elb.DescribeListenersOutput{Listeners: []elbtypes.Listener{
		{ListenerArn: aws.String("arn:listener/http"), Protocol: elbtypes.ProtocolEnumHttp},
		{ListenerArn: aws.String("arn:listener/old"), Protocol: elbtypes.ProtocolEnumHttps, SslPolicy: aws.String("ELBSecurityPolicy-2016-08")},
		{ListenerArn: aws.String("arn:listener/pq"), Protocol: elbtypes.ProtocolEnumHttps, SslPolicy: aws.String("ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09")},
	}}, nil
}

func TestELBListeners(t *testing.T) {
	got, err := elbListeners(context.Background(), fakeELB{})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d assets, want 2 (the HTTP listener has no TLS): %+v", len(got), got)
	}
	if got[0].Status != inventory.StatusVulnerable || got[1].Status != inventory.StatusPQHybrid {
		t.Errorf("statuses = %q, %q", got[0].Status, got[1].Status)
	}
}

type fakeKMS struct{}

func (fakeKMS) ListKeys(context.Context, *kms.ListKeysInput, ...func(*kms.Options)) (*kms.ListKeysOutput, error) {
	return &kms.ListKeysOutput{Keys: []kmstypes.KeyListEntry{{KeyArn: aws.String("arn:key/denied")}, {KeyArn: aws.String("arn:key/mldsa")}}}, nil
}

func (fakeKMS) DescribeKey(_ context.Context, in *kms.DescribeKeyInput, _ ...func(*kms.Options)) (*kms.DescribeKeyOutput, error) {
	if aws.ToString(in.KeyId) == "arn:key/denied" {
		return nil, errors.New("AccessDeniedException")
	}
	return &kms.DescribeKeyOutput{KeyMetadata: &kmstypes.KeyMetadata{Arn: in.KeyId, KeySpec: kmstypes.KeySpecMlDsa65}}, nil
}

func TestKMSKeepsGoingAfterDeniedKey(t *testing.T) {
	got, err := kmsKeys(context.Background(), fakeKMS{})
	if err == nil {
		t.Error("want the denied key reported as an error")
	}
	if len(got) != 1 || got[0].Status != inventory.StatusPQ {
		t.Errorf("assets = %+v, want the ML-DSA key", got)
	}
}

type fakeTransfer struct{ policyCalls int }

func (f *fakeTransfer) ListServers(context.Context, *transfer.ListServersInput, ...func(*transfer.Options)) (*transfer.ListServersOutput, error) {
	return &transfer.ListServersOutput{Servers: []transfertypes.ListedServer{{ServerId: aws.String("s-1")}, {ServerId: aws.String("s-2")}}}, nil
}

func (f *fakeTransfer) DescribeServer(_ context.Context, in *transfer.DescribeServerInput, _ ...func(*transfer.Options)) (*transfer.DescribeServerOutput, error) {
	return &transfer.DescribeServerOutput{Server: &transfertypes.DescribedServer{
		Arn: aws.String("arn:server/" + aws.ToString(in.ServerId)), SecurityPolicyName: aws.String("TransferSecurityPolicy-2025-03"),
	}}, nil
}

func (f *fakeTransfer) DescribeSecurityPolicy(context.Context, *transfer.DescribeSecurityPolicyInput, ...func(*transfer.Options)) (*transfer.DescribeSecurityPolicyOutput, error) {
	f.policyCalls++
	return &transfer.DescribeSecurityPolicyOutput{SecurityPolicy: &transfertypes.DescribedSecurityPolicy{
		SshKexs: []string{"mlkem768x25519-sha256", "curve25519-sha256"},
	}}, nil
}

func TestTransferLooksUpEachPolicyOnce(t *testing.T) {
	f := &fakeTransfer{}
	got, err := transferServers(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Status != inventory.StatusPQHybrid {
		t.Errorf("assets = %+v", got)
	}
	if f.policyCalls != 1 {
		t.Errorf("DescribeSecurityPolicy called %d times, want 1", f.policyCalls)
	}
}
