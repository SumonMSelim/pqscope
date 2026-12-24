package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/SumonMSelim/pqscope/internal/inventory"
	"github.com/SumonMSelim/pqscope/internal/prioritize"
	"github.com/SumonMSelim/pqscope/internal/scorecard"
)

func TestPrintScorecard(t *testing.T) {
	c := scorecard.Card{
		All:    scorecard.Count{Done: 1, Total: 3},
		ByTier: map[prioritize.Priority]scorecard.Count{prioritize.P1: {Done: 1, Total: 2}},
		Open:   2, OpenWithOwner: 1,
		Regressed: []inventory.Asset{{Service: "elbv2", Resource: "arn:listener/x", Algorithm: "ELBSecurityPolicy-2016-08", Status: inventory.StatusVulnerable}},
	}
	var buf bytes.Buffer
	if err := PrintScorecard(&buf, c, true); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{"| All | 1 | 3 | 33% |", "(by 2030) | 1 | 2 | 50% |", "(by 2035) | 0 | 0 | - |",
		"With an owner: 1.", "0 fixed, 0 new, 1 regressed", "### Regressed", "`arn:listener/x`"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "### Fixed") {
		t.Errorf("empty sections should be left out:\n%s", out)
	}

	buf.Reset()
	if err := PrintScorecard(&buf, c, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "No previous inventory") || strings.Contains(buf.String(), "Since the last scan") {
		t.Errorf("first scorecard should not show changes:\n%s", buf.String())
	}
}
