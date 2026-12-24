package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/SumonMSelim/pqscope/internal/inventory"
)

// server starts a TLS server with the given key exchange groups and returns its address.
func server(t *testing.T, minVersion uint16, groups ...tls.CurveID) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"localhost"}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates:     []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:       minVersion,
		CurvePreferences: groups,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _ = c.(*tls.Conn).Handshake(); c.Close() }() // some test clients fail on purpose
		}
	}()
	return ln.Addr().String()
}

func TestProbe(t *testing.T) {
	opts := Options{Timeout: 5 * time.Second, Insecure: true}
	tests := []struct {
		name          string
		addr          string
		wantStatus    inventory.Status
		wantGroup     tls.CurveID
		classicalFail bool
	}{
		{"hybrid server", server(t, tls.VersionTLS12, tls.X25519MLKEM768, tls.X25519), inventory.StatusPQHybrid, tls.X25519MLKEM768, false},
		{"classical server", server(t, tls.VersionTLS12, tls.X25519, tls.CurveP256), inventory.StatusVulnerable, tls.X25519, false},
		{"ML-KEM only server", server(t, tls.VersionTLS13, tls.X25519MLKEM768), inventory.StatusPQHybrid, tls.X25519MLKEM768, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := Probe(context.Background(), tt.addr, opts)
			if r.Err != nil {
				t.Fatal(r.Err)
			}
			if r.Status != tt.wantStatus || r.Group != tt.wantGroup || r.Version != tls.VersionTLS13 {
				t.Errorf("got %s %s %s, want %s %s TLS 1.3", r.Status, r.Group, tls.VersionName(r.Version), tt.wantStatus, tt.wantGroup)
			}
			if (r.Classical != nil) != tt.classicalFail {
				t.Errorf("classical client error = %v, want failure %v", r.Classical, tt.classicalFail)
			}
		})
	}
}

func TestProbeChecksCertificatesByDefault(t *testing.T) {
	r := Probe(context.Background(), server(t, tls.VersionTLS12, tls.X25519MLKEM768), Options{Timeout: 5 * time.Second})
	if r.Err == nil {
		t.Error("self-signed certificate accepted without -insecure")
	}
}

func TestProbeDefaultsToPort443(t *testing.T) {
	// A closed local port fails fast, so this only checks the address the probe dialed.
	r := Probe(context.Background(), "127.0.0.1", Options{Timeout: time.Second})
	var opErr *net.OpError
	if r.Err == nil || !asOpError(r.Err, &opErr) || opErr.Addr == nil || opErr.Addr.String() != "127.0.0.1:443" {
		t.Errorf("err = %v, want a dial error for 127.0.0.1:443", r.Err)
	}
}

func asOpError(err error, target **net.OpError) bool {
	e, ok := err.(*net.OpError)
	if ok {
		*target = e
	}
	return ok
}
