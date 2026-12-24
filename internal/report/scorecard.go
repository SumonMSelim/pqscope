package report

import (
	"fmt"
	"io"

	"github.com/SumonMSelim/pqscope/internal/inventory"
	"github.com/SumonMSelim/pqscope/internal/prioritize"
	"github.com/SumonMSelim/pqscope/internal/scorecard"
)

// PrintScorecard writes the scorecard as Markdown, ready to paste into a
// monthly update. withPrev says whether a previous inventory was compared.
func PrintScorecard(w io.Writer, c scorecard.Card, withPrev bool) error {
	fmt.Fprintln(w, "| Scope | Post-quantum | Total | Share |")
	fmt.Fprintln(w, "|---|---|---|---|")
	row := func(name string, n scorecard.Count) {
		fmt.Fprintf(w, "| %s | %d | %d | %s |\n", name, n.Done, n.Total, share(n))
	}
	row("All", c.All)
	row("P1, confidentiality, 10+ years or unknown (by 2030)", c.ByTier[prioritize.P1])
	row("P2, confidentiality, under 10 years (by 2035)", c.ByTier[prioritize.P2])
	row("P3, signatures and certificates", c.ByTier[prioritize.P3])
	fmt.Fprintf(w, "\nOpen items: %d. With an owner: %d. With a shelf life: %d.\n", c.Open, c.OpenWithOwner, c.OpenWithShelfLife)
	if !withPrev {
		_, err := fmt.Fprintln(w, "\nNo previous inventory given, so no changes are shown.")
		return err
	}
	fmt.Fprintf(w, "\nSince the last scan: %d fixed, %d new, %d regressed.\n", len(c.Fixed), len(c.New), len(c.Regressed))
	list(w, "Regressed (was post-quantum, is not now)", c.Regressed)
	list(w, "New exposures", c.New)
	list(w, "Fixed", c.Fixed)
	return nil
}

func list(w io.Writer, title string, as []inventory.Asset) {
	if len(as) == 0 {
		return
	}
	fmt.Fprintf(w, "\n### %s\n\n", title)
	for _, a := range as {
		fmt.Fprintf(w, "- %s `%s` (%s, %s)\n", a.Service, a.Resource, a.Algorithm, a.Status)
	}
}

func share(n scorecard.Count) string {
	if n.Total == 0 {
		return "-"
	}
	return fmt.Sprintf("%d%%", n.Done*100/n.Total)
}
