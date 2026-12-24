package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SumonMSelim/pqscope/internal/cbom"
	"github.com/SumonMSelim/pqscope/internal/inventory"
)

func TestRun(t *testing.T) {
	tests := []struct {
		args    []string
		wantErr bool
		wantOut string
	}{
		{args: []string{"version"}, wantOut: "dev\n"},
		{args: []string{"aws", "discover", "-h"}},
		{args: []string{}, wantErr: true},
		{args: []string{"gcp", "discover"}, wantErr: true},
		{args: []string{"prioritize"}, wantErr: true}, // -in is required
		{args: []string{"prioritize", "-in", "missing.json"}, wantErr: true},
		{args: []string{"scorecard"}, wantErr: true}, // -in is required
		{args: []string{"probe"}, wantErr: true},     // needs a target
		{args: []string{"probe", "-timeout", "1s", "127.0.0.1:1"}, wantErr: true},
	}
	for _, tt := range tests {
		var stdout, stderr bytes.Buffer
		err := run(context.Background(), tt.args, &stdout, &stderr)
		if (err != nil) != tt.wantErr {
			t.Errorf("run(%v) error = %v, wantErr %v", tt.args, err, tt.wantErr)
		}
		if tt.wantOut != "" && stdout.String() != tt.wantOut {
			t.Errorf("run(%v) stdout = %q, want %q", tt.args, stdout.String(), tt.wantOut)
		}
	}
}

func TestPrioritizeReadsDiscoverOutput(t *testing.T) {
	dir := t.TempDir()
	in, register := filepath.Join(dir, "inventory.cbom.json"), filepath.Join(dir, "register.csv")
	assets := []inventory.Asset{{Service: "transfer", Resource: "arn:server/a", Purpose: inventory.PurposeConfidentiality,
		Algorithm: "TransferSecurityPolicy-2018-11", Status: inventory.StatusVulnerable,
		Tags: map[string]string{"pqc:shelf-life": "25", "pqc:owner": "finance"}}}
	if err := writeCBOM(in, cbom.Build(assets, "test", time.Now())); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	if err := run(context.Background(), []string{"prioritize", "-in", in, "-csv", register}, &stdout, &stderr); err != nil {
		t.Fatalf("run: %v (stderr %q)", err, stderr.String())
	}
	if out := stdout.String(); !strings.Contains(out, "P1") || !strings.Contains(out, "finance") {
		t.Errorf("stdout = %q", out)
	}
	csv, err := os.ReadFile(register) //nolint:gosec // a path in the test temp dir
	if err != nil || !strings.Contains(string(csv), "P1,25,finance") {
		t.Errorf("register = %q, err %v", csv, err)
	}
}

func TestScorecardFailsOnRegression(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, s inventory.Status) string {
		p := filepath.Join(dir, name)
		a := []inventory.Asset{{Service: "elbv2", Resource: "arn:listener/a", Purpose: inventory.PurposeConfidentiality, Status: s}}
		if err := writeCBOM(p, cbom.Build(a, "test", time.Now())); err != nil {
			t.Fatal(err)
		}
		return p
	}
	last, now := write("last.json", inventory.StatusPQHybrid), write("now.json", inventory.StatusVulnerable)

	var stdout, stderr bytes.Buffer
	if err := run(context.Background(), []string{"scorecard", "-in", now}, &stdout, &stderr); err != nil {
		t.Errorf("first scorecard should pass: %v", err)
	}
	stdout.Reset()
	err := run(context.Background(), []string{"scorecard", "-in", now, "-prev", last}, &stdout, &stderr)
	if err == nil || !strings.Contains(stdout.String(), "1 regressed") {
		t.Errorf("err = %v, stdout = %q; want a regression", err, stdout.String())
	}
}
