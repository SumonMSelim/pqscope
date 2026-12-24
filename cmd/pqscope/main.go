// Command pqscope finds where an organization uses quantum-vulnerable
// cryptography, starting with AWS.
//
//	pqscope aws discover [flags]
//	pqscope prioritize -in inventory.cbom.json [flags]
//	pqscope probe [flags] host[:port]...
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/aws/aws-sdk-go-v2/config"

	"github.com/SumonMSelim/pqscope/internal/awsscan"
	"github.com/SumonMSelim/pqscope/internal/cbom"
	"github.com/SumonMSelim/pqscope/internal/inventory"
	"github.com/SumonMSelim/pqscope/internal/prioritize"
	"github.com/SumonMSelim/pqscope/internal/probe"
	"github.com/SumonMSelim/pqscope/internal/report"
	"github.com/SumonMSelim/pqscope/internal/scorecard"
)

// version is set at build time with -ldflags "-X main.version=v1.2.3".
var version = "dev"

const usage = `pqscope finds quantum-vulnerable cryptography.

Usage:
  pqscope aws discover [flags]   inventory KMS keys, certificates and TLS/SSH policies
  pqscope prioritize [flags]     rank an inventory into a backlog by purpose and shelf life
  pqscope scorecard [flags]      score progress and show what changed since the last scan
  pqscope probe [flags] host...  handshake with TLS endpoints and report the key exchange
  pqscope version

Run "pqscope <command> -h" for flags.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "pqscope:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	switch {
	case len(args) >= 2 && args[0] == "aws" && args[1] == "discover":
		return awsDiscover(ctx, args[2:], stdout, stderr)
	case len(args) >= 1 && args[0] == "prioritize":
		return prioritizeCmd(args[1:], stdout, stderr)
	case len(args) >= 1 && args[0] == "scorecard":
		return scorecardCmd(args[1:], stdout, stderr)
	case len(args) >= 1 && args[0] == "probe":
		return probeCmd(ctx, args[1:], stdout, stderr)
	case len(args) == 1 && args[0] == "version":
		fmt.Fprintln(stdout, version)
		return nil
	case len(args) == 0:
		fmt.Fprint(stderr, usage)
		return errors.New("no command given")
	default:
		fmt.Fprint(stderr, usage)
		return errors.New("unknown command")
	}
}

func awsDiscover(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("pqscope aws discover", flag.ContinueOnError)
	fs.SetOutput(stderr)
	profile := fs.String("profile", "", "AWS profile (default: the standard credential chain)")
	regions := fs.String("regions", "", "comma-separated regions (default: every enabled region)")
	orgRole := fs.String("org-role", "", "scan every active account in the AWS Organization by assuming this role")
	output := fs.String("o", "", "write a CycloneDX 1.6 CBOM to this file")
	concurrency := fs.Int("concurrency", 8, "parallel collectors")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}

	opts := []func(*config.LoadOptions) error{config.WithRetryMaxAttempts(8)}
	if *profile != "" {
		opts = append(opts, config.WithSharedConfigProfile(*profile))
	}
	cfg, err := config.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return fmt.Errorf("load AWS config: %w", err)
	}
	if cfg.Region == "" {
		cfg.Region = "us-east-1" // only used for STS, Organizations and DescribeRegions
	}

	scanOpts := awsscan.Options{OrgRole: *orgRole, Concurrency: *concurrency}
	if *regions != "" {
		scanOpts.Regions = strings.Split(*regions, ",")
	}
	assets, scanErr := awsscan.Scan(ctx, cfg, scanOpts)
	if scanErr != nil && assets == nil {
		return scanErr
	}

	if *output != "" {
		if err := writeCBOM(*output, cbom.Build(assets, version, time.Now())); err != nil {
			return err
		}
	}
	if err := report.Print(stdout, assets); err != nil {
		return err
	}
	if scanErr != nil {
		// Partial results are still useful, but an incomplete inventory must not look complete.
		return fmt.Errorf("inventory is incomplete:\n%w", scanErr)
	}
	return nil
}

func prioritizeCmd(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("pqscope prioritize", flag.ContinueOnError)
	fs.SetOutput(stderr)
	in := fs.String("in", "", "CBOM written by pqscope aws discover (required)")
	csvPath := fs.String("csv", "", "also write the backlog as a CSV risk register to this file")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if *in == "" {
		fs.Usage()
		return errors.New("-in is required")
	}

	assets, err := readCBOM(*in)
	if err != nil {
		return err
	}
	items := prioritize.Rank(assets)

	if *csvPath != "" {
		if err := writeFile(*csvPath, func(w io.Writer) error { return report.WriteRegister(w, items) }); err != nil {
			return err
		}
	}
	return report.PrintBacklog(stdout, items)
}

func scorecardCmd(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("pqscope scorecard", flag.ContinueOnError)
	fs.SetOutput(stderr)
	in := fs.String("in", "", "CBOM from the latest pqscope aws discover (required)")
	prev := fs.String("prev", "", "CBOM from the previous scan, to show what changed")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if *in == "" {
		fs.Usage()
		return errors.New("-in is required")
	}
	cur, err := readCBOM(*in)
	if err != nil {
		return err
	}
	var before []inventory.Asset
	if *prev != "" {
		if before, err = readCBOM(*prev); err != nil {
			return err
		}
		if before == nil {
			before = []inventory.Asset{} // an empty previous scan still means "compare"
		}
	}
	card := scorecard.Build(cur, before)
	if err := report.PrintScorecard(stdout, card, before != nil); err != nil {
		return err
	}
	if len(card.Regressed) > 0 {
		return fmt.Errorf("%d assets regressed from post-quantum to classical", len(card.Regressed))
	}
	return nil
}

func readCBOM(path string) ([]inventory.Asset, error) {
	f, err := os.Open(path) //nolint:gosec // the user names the file in a flag
	if err != nil {
		return nil, fmt.Errorf("open CBOM: %w", err)
	}
	defer f.Close()
	return cbom.Read(f)
}

func probeCmd(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("pqscope probe", flag.ContinueOnError)
	fs.SetOutput(stderr)
	timeout := fs.Duration("timeout", 10*time.Second, "timeout per handshake")
	insecure := fs.Bool("insecure", false, "skip certificate checks (only handshake parameters are read)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() == 0 {
		fs.Usage()
		return errors.New("give at least one host or host:port")
	}

	var results []probe.Result
	notPQ := 0
	for _, target := range fs.Args() {
		r := probe.Probe(ctx, target, probe.Options{Timeout: *timeout, Insecure: *insecure})
		if r.Err != nil || (r.Status != inventory.StatusPQHybrid && r.Status != inventory.StatusPQ) {
			notPQ++
		}
		results = append(results, r)
	}
	if err := report.PrintProbes(stdout, results); err != nil {
		return err
	}
	if notPQ > 0 {
		return fmt.Errorf("%d of %d targets did not negotiate post-quantum key exchange", notPQ, len(results))
	}
	return nil
}

func writeCBOM(path string, bom *cdx.BOM) error {
	return writeFile(path, func(w io.Writer) error { return cbom.Write(w, bom) })
}

// writeFile creates path and reports a failed close, which can mean lost data.
func writeFile(path string, write func(io.Writer) error) (err error) {
	f, err := os.Create(path) //nolint:gosec // the user names the file in a flag
	if err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}
	defer func() {
		if cerr := f.Close(); err == nil {
			err = cerr
		}
	}()
	if err := write(f); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}
