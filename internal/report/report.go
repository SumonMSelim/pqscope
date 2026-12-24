// Package report prints an inventory for people: the assets that need work,
// then a count per service and status.
package report

import (
	"fmt"
	"io"
	"maps"
	"slices"
	"text/tabwriter"

	"github.com/SumonMSelim/pqscope/internal/inventory"
)

// Print writes the vulnerable and to-verify assets, then the totals.
func Print(w io.Writer, assets []inventory.Asset) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "STATUS\tACCOUNT\tREGION\tSERVICE\tALGORITHM\tRESOURCE")
	for _, a := range assets {
		if a.Status == inventory.StatusVulnerable || a.Status == inventory.StatusVerify {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", a.Status, a.Account, a.Region, a.Service, a.Algorithm, a.Resource)
		}
	}
	if err := tw.Flush(); err != nil {
		return err
	}

	counts := map[string]map[inventory.Status]int{}
	for _, a := range assets {
		if counts[a.Service] == nil {
			counts[a.Service] = map[inventory.Status]int{}
		}
		counts[a.Service][a.Status]++
	}
	statuses := []inventory.Status{inventory.StatusVulnerable, inventory.StatusVerify,
		inventory.StatusPQHybrid, inventory.StatusPQ, inventory.StatusNotAffected}

	fmt.Fprintln(w)
	fmt.Fprintln(tw, "SERVICE\tVULNERABLE\tVERIFY\tPQ-HYBRID\tPQ\tNOT-AFFECTED")
	for _, service := range slices.Sorted(maps.Keys(counts)) {
		fmt.Fprint(tw, service)
		for _, s := range statuses {
			fmt.Fprintf(tw, "\t%d", counts[service][s])
		}
		fmt.Fprintln(tw)
	}
	return tw.Flush()
}
