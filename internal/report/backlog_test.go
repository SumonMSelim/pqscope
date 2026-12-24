package report

import (
	"bytes"
	"encoding/csv"
	"strings"
	"testing"

	"github.com/SumonMSelim/pqscope/internal/inventory"
	"github.com/SumonMSelim/pqscope/internal/prioritize"
)

var items = []prioritize.Item{
	{Asset: inventory.Asset{Service: "transfer", Resource: "arn:server/a", Algorithm: "TransferSecurityPolicy-2018-11",
		Status: inventory.StatusVulnerable, Purpose: inventory.PurposeConfidentiality},
		Priority: prioritize.P1, ShelfLife: 25, Owner: "finance"},
	{Asset: inventory.Asset{Service: "apigateway", Resource: "arn:api/b", Algorithm: "TLS_1_0",
		Status: inventory.StatusVulnerable, Purpose: inventory.PurposeConfidentiality},
		Priority: prioritize.P1, ShelfLife: prioritize.Unknown},
}

func TestPrintBacklogCountsGaps(t *testing.T) {
	var buf bytes.Buffer
	if err := PrintBacklog(&buf, items); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{"25y", "finance", "?", "P1 2, P2 0, P3 0. Without owner: 1. Without shelf life: 1."} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

func TestWriteRegisterLeavesDecisionEmpty(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteRegister(&buf, items); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&buf).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 || rows[0][10] != "decision" || rows[1][1] != "25" || rows[2][1] != "" || rows[1][10] != "" {
		t.Errorf("rows = %q", rows)
	}
}
