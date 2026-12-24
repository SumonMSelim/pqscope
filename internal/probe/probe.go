// Package probe checks what a TLS endpoint really negotiates. Configuration
// only says what an endpoint offers; a handshake shows what a client gets.
package probe

import (
	"context"
	"crypto/tls"
	"net"
	"time"

	"github.com/SumonMSelim/pqscope/internal/inventory"
)

// Groups are set explicitly, not left to Go's defaults, so a GODEBUG setting
// such as tlsmlkem=0 cannot silently turn the modern client classical.
var (
	modernGroups = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024,
		tls.X25519, tls.CurveP256, tls.CurveP384}
	classicalGroups = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}
)

// Result is what one target negotiated.
type Result struct {
	Target    string
	Version   uint16      // TLS version the modern client negotiated
	Group     tls.CurveID // key exchange the modern client negotiated
	Status    inventory.Status
	Err       error // the modern client's handshake failed
	Classical error // the classical-only client's handshake failed; nil means it connected
}

// Options for Probe.
type Options struct {
	Timeout  time.Duration // per handshake
	Insecure bool          // skip certificate checks; only handshake parameters are read
}

// Probe handshakes with target (host or host:port, port 443 by default)
// twice: as a modern client that offers hybrid ML-KEM first, and as a
// classical-only client, to show that older clients still connect.
func Probe(ctx context.Context, target string, opts Options) Result {
	r := Result{Target: target}
	addr, host := target, target
	if h, _, err := net.SplitHostPort(target); err == nil {
		host = h
	} else {
		addr = net.JoinHostPort(target, "443")
	}

	state, err := handshake(ctx, addr, host, modernGroups, opts)
	if err != nil {
		r.Err = err
	} else {
		r.Version, r.Group, r.Status = state.Version, state.CurveID, Classify(state.CurveID)
	}
	_, r.Classical = handshake(ctx, addr, host, classicalGroups, opts)
	return r
}

// Classify rates a negotiated key exchange group.
func Classify(g tls.CurveID) inventory.Status {
	switch g {
	case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024:
		return inventory.StatusPQHybrid
	case tls.MLKEM1024:
		return inventory.StatusPQ
	}
	return inventory.StatusVulnerable
}

func handshake(ctx context.Context, addr, host string, groups []tls.CurveID, opts Options) (tls.ConnectionState, error) {
	ctx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()
	d := tls.Dialer{Config: &tls.Config{
		ServerName:         host,
		MinVersion:         tls.VersionTLS12,
		CurvePreferences:   groups,
		InsecureSkipVerify: opts.Insecure, //nolint:gosec // opt-in; no application data is sent
	}}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer conn.Close()
	return conn.(*tls.Conn).ConnectionState(), nil
}
