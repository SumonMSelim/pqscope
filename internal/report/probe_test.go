package report

import (
	"bytes"
	"crypto/tls"
	"errors"
	"strings"
	"testing"

	"github.com/SumonMSelim/pqscope/internal/inventory"
	"github.com/SumonMSelim/pqscope/internal/probe"
)

func TestPrintProbes(t *testing.T) {
	var buf bytes.Buffer
	err := PrintProbes(&buf, []probe.Result{
		{Target: "a.example:443", Version: tls.VersionTLS13, Group: tls.X25519MLKEM768, Status: inventory.StatusPQHybrid},
		{Target: "b.example:443", Version: tls.VersionTLS12, Group: tls.CurveP256, Status: inventory.StatusVulnerable,
			Classical: errors.New("handshake failure")},
		{Target: "c.example:443", Err: errors.New("timeout"), Classical: errors.New("timeout")},
	})
	if err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{"TLS 1.3", "X25519MLKEM768", "pq-hybrid", "connects", "CurveP256", "fails: handshake failure", "error: timeout"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}
