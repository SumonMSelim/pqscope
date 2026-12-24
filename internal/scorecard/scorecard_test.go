package scorecard

import (
	"testing"

	"github.com/SumonMSelim/pqscope/internal/inventory"
	"github.com/SumonMSelim/pqscope/internal/prioritize"
)

func asset(res string, p inventory.Purpose, s inventory.Status, tags map[string]string) inventory.Asset {
	return inventory.Asset{Account: "111122223333", Region: "eu-west-1", Service: "svc", Resource: res, Purpose: p, Status: s, Tags: tags}
}

func TestBuild(t *testing.T) {
	conf, auth := inventory.PurposeConfidentiality, inventory.PurposeAuthenticity
	vuln, hybrid := inventory.StatusVulnerable, inventory.StatusPQHybrid
	owned := map[string]string{prioritize.TagOwner: "web", prioritize.TagShelfLife: "3"}

	prev := []inventory.Asset{
		asset("fixed", conf, vuln, nil),
		asset("regressed", conf, hybrid, nil),
		asset("still-open", conf, vuln, owned),
		asset("symmetric", conf, inventory.StatusNotAffected, nil),
		asset("removed", conf, vuln, nil),
	}
	cur := []inventory.Asset{
		asset("fixed", conf, hybrid, nil),
		asset("regressed", conf, vuln, nil),
		asset("still-open", conf, vuln, owned),
		asset("symmetric", conf, inventory.StatusNotAffected, nil),
		asset("new-signer", auth, vuln, nil),
		asset("new-pq", conf, inventory.StatusPQ, nil),
	}

	c := Build(cur, prev)
	if c.All != (Count{Done: 2, Total: 5}) {
		t.Errorf("All = %+v, want 2 of 5 (symmetric left out)", c.All)
	}
	// fixed, regressed and new-pq are untagged, so P1; still-open has 3 years, so P2.
	wantTiers := map[prioritize.Priority]Count{prioritize.P1: {2, 3}, prioritize.P2: {0, 1}, prioritize.P3: {0, 1}}
	for p, want := range wantTiers {
		if c.ByTier[p] != want {
			t.Errorf("ByTier[%s] = %+v, want %+v", p, c.ByTier[p], want)
		}
	}
	if c.Open != 3 || c.OpenWithOwner != 1 || c.OpenWithShelfLife != 1 {
		t.Errorf("open = %d, owner %d, shelf life %d; want 3, 1, 1", c.Open, c.OpenWithOwner, c.OpenWithShelfLife)
	}
	names := func(as []inventory.Asset) []string {
		var out []string
		for _, a := range as {
			out = append(out, a.Resource)
		}
		return out
	}
	for label, pair := range map[string][2][]string{
		"Fixed":     {names(c.Fixed), {"fixed"}},
		"New":       {names(c.New), {"new-signer"}}, // new-pq is new but already done
		"Regressed": {names(c.Regressed), {"regressed"}},
	} {
		if len(pair[0]) != len(pair[1]) || (len(pair[0]) > 0 && pair[0][0] != pair[1][0]) {
			t.Errorf("%s = %v, want %v", label, pair[0], pair[1])
		}
	}
}

func TestBuildWithoutPrevious(t *testing.T) {
	c := Build([]inventory.Asset{asset("a", inventory.PurposeConfidentiality, inventory.StatusVulnerable, nil)}, nil)
	if c.All.Total != 1 || c.Fixed != nil || c.New != nil || c.Regressed != nil {
		t.Errorf("first scorecard = %+v, want totals only", c)
	}
}

// The same resource ID in two regions is two assets.
func TestBuildKeysOnRegion(t *testing.T) {
	a := asset("s-123", inventory.PurposeConfidentiality, inventory.StatusPQHybrid, nil)
	b := a
	b.Region, b.Status = "us-east-1", inventory.StatusVulnerable
	if c := Build([]inventory.Asset{a, b}, []inventory.Asset{a}); len(c.Regressed) != 0 || len(c.New) != 1 {
		t.Errorf("regressed %d, new %d; want 0, 1", len(c.Regressed), len(c.New))
	}
}
