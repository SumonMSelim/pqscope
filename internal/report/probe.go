package report

import (
	"crypto/tls"
	"fmt"
	"io"
	"text/tabwriter"

	"github.com/SumonMSelim/pqscope/internal/probe"
)

// PrintProbes writes one row per target: what a modern client negotiated, and
// whether a classical-only client still connects.
func PrintProbes(w io.Writer, results []probe.Result) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "TARGET\tTLS\tGROUP\tSTATUS\tCLASSICAL CLIENT")
	for _, r := range results {
		classical := "connects"
		if r.Classical != nil {
			classical = "fails: " + r.Classical.Error()
		}
		if r.Err != nil {
			fmt.Fprintf(tw, "%s\t-\t-\terror: %v\t%s\n", r.Target, r.Err, classical)
			continue
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", r.Target, tls.VersionName(r.Version), r.Group, r.Status, classical)
	}
	return tw.Flush()
}
