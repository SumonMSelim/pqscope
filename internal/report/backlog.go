package report

import (
	"encoding/csv"
	"fmt"
	"io"
	"strconv"
	"text/tabwriter"

	"github.com/SumonMSelim/pqscope/internal/prioritize"
)

// PrintBacklog writes the ranked backlog, then how many items each tier
// holds and how many still lack an owner or a shelf life.
func PrintBacklog(w io.Writer, items []prioritize.Item) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "PRIORITY\tSHELF-LIFE\tOWNER\tSERVICE\tALGORITHM\tSTATUS\tRESOURCE")
	counts := map[prioritize.Priority]int{}
	var noOwner, noShelfLife int
	for _, it := range items {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", it.Priority, years(it.ShelfLife), or(it.Owner, "-"),
			it.Service, it.Algorithm, it.Status, it.Resource)
		counts[it.Priority]++
		if it.Owner == "" {
			noOwner++
		}
		if it.ShelfLife == prioritize.Unknown {
			noShelfLife++
		}
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	_, err := fmt.Fprintf(w, "\nP1 %d, P2 %d, P3 %d. Without owner: %d. Without shelf life: %d.\n",
		counts[prioritize.P1], counts[prioritize.P2], counts[prioritize.P3], noOwner, noShelfLife)
	return err
}

// WriteRegister writes the backlog as a CSV risk register. The decision and
// review_date columns are left empty for owners to fill in.
func WriteRegister(w io.Writer, items []prioritize.Item) error {
	rows := [][]string{{"priority", "shelf_life_years", "owner", "account", "region", "service",
		"purpose", "algorithm", "status", "resource", "decision", "review_date"}}
	for _, it := range items {
		shelf := ""
		if it.ShelfLife != prioritize.Unknown {
			shelf = strconv.Itoa(it.ShelfLife)
		}
		rows = append(rows, []string{string(it.Priority), shelf, it.Owner, it.Account, it.Region, it.Service,
			string(it.Purpose), it.Algorithm, string(it.Status), it.Resource, "", ""})
	}
	return csv.NewWriter(w).WriteAll(rows)
}

func years(n int) string {
	if n == prioritize.Unknown {
		return "?"
	}
	return strconv.Itoa(n) + "y"
}

func or(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}
