package prioritize

import (
	"testing"

	"github.com/SumonMSelim/pqscope/internal/inventory"
)

func TestRank(t *testing.T) {
	conf, auth := inventory.PurposeConfidentiality, inventory.PurposeAuthenticity
	vuln, verify := inventory.StatusVulnerable, inventory.StatusVerify
	tags := func(years, owner string) map[string]string {
		return map[string]string{TagShelfLife: years, TagOwner: owner}
	}
	assets := []inventory.Asset{
		{Resource: "short", Purpose: conf, Status: vuln, Tags: tags("2", "web")},
		{Resource: "signing", Purpose: auth, Status: vuln, Tags: tags("30", "pki")},
		{Resource: "done", Purpose: conf, Status: inventory.StatusPQHybrid, Tags: tags("25", "x")},
		{Resource: "symmetric", Purpose: conf, Status: inventory.StatusNotAffected},
		{Resource: "archive", Purpose: conf, Status: vuln, Tags: tags("25", "finance")},
		{Resource: "edge", Purpose: conf, Status: verify, Tags: tags("10", "web")},
		{Resource: "untagged", Purpose: conf, Status: vuln},
		{Resource: "bad-tag", Purpose: conf, Status: vuln, Tags: tags("ten", "ops")},
		{Resource: "old-cbom", Status: vuln, Tags: tags("3", "")},
	}
	want := []struct {
		resource  string
		priority  Priority
		shelfLife int
	}{
		{"bad-tag", P1, Unknown}, // unknown first, then by resource
		{"untagged", P1, Unknown},
		{"archive", P1, 25},
		{"edge", P1, 10}, // exactly 10 years is high risk
		{"old-cbom", P2, 3},
		{"short", P2, 2},
		{"signing", P3, 30},
	}
	got := Rank(assets)
	if len(got) != len(want) {
		t.Fatalf("got %d items, want %d: %+v", len(got), len(want), got)
	}
	for i, w := range want {
		g := got[i]
		if g.Resource != w.resource || g.Priority != w.priority || g.ShelfLife != w.shelfLife {
			t.Errorf("item %d = %s %s %d, want %s %s %d", i, g.Resource, g.Priority, g.ShelfLife, w.resource, w.priority, w.shelfLife)
		}
	}
	if got[2].Owner != "finance" {
		t.Errorf("owner = %q, want finance", got[2].Owner)
	}
}

func TestRankPutsVulnerableBeforeVerify(t *testing.T) {
	got := Rank([]inventory.Asset{
		{Resource: "a", Purpose: inventory.PurposeConfidentiality, Status: inventory.StatusVerify},
		{Resource: "b", Purpose: inventory.PurposeConfidentiality, Status: inventory.StatusVulnerable},
	})
	if got[0].Resource != "b" {
		t.Errorf("first = %s, want the confirmed vulnerable asset", got[0].Resource)
	}
}
