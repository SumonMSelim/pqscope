package inventory

import "testing"

func TestKMSKeySpec(t *testing.T) {
	tests := map[string]Status{
		"ML_DSA_65":             StatusPQ,
		"ML_KEM_768":            StatusPQ,
		"SYMMETRIC_DEFAULT":     StatusNotAffected,
		"HMAC_256":              StatusNotAffected,
		"RSA_2048":              StatusVulnerable,
		"ECC_NIST_P256":         StatusVulnerable,
		"ECC_NIST_EDWARDS25519": StatusVulnerable,
		"SM2":                   StatusVulnerable,
		"SOMETHING_NEW":         StatusVerify,
	}
	for spec, want := range tests {
		if got := KMSKeySpec(spec); got != want {
			t.Errorf("KMSKeySpec(%q) = %q, want %q", spec, got, want)
		}
	}
}

func TestCertKeyAlgorithm(t *testing.T) {
	tests := map[string]Status{
		"ML_DSA_87":     StatusPQ,
		"RSA_2048":      StatusVulnerable,
		"EC_prime256v1": StatusVulnerable,
		"RSA-2048":      StatusVulnerable, // as ACM's ListCertificates returns it
		"EC-prime256v1": StatusVulnerable,
		"SM2":           StatusVulnerable,
		"":              StatusVerify,
	}
	for alg, want := range tests {
		if got := CertKeyAlgorithm(alg); got != want {
			t.Errorf("CertKeyAlgorithm(%q) = %q, want %q", alg, got, want)
		}
	}
}

func TestTLSPolicy(t *testing.T) {
	tests := map[string]Status{
		"ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09":      StatusPQHybrid,
		"ELBSecurityPolicy-TLS13-1-2-Res-FIPS-PQ-2025-09": StatusPQHybrid,
		"SecurityPolicy_TLS13_1_2_PQ_2025_09":             StatusPQHybrid,
		"ELBSecurityPolicy-2016-08":                       StatusVulnerable,
		"ELBSecurityPolicy-TLS13-1-2-2021-06":             StatusVulnerable,
		"TLS_1_2":                                         StatusVulnerable,
		"Policy-PQX-not-a-token":                          StatusVulnerable,
	}
	for name, want := range tests {
		if got := TLSPolicy(name); got != want {
			t.Errorf("TLSPolicy(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestSSHKexs(t *testing.T) {
	if got := SSHKexs([]string{"curve25519-sha256", "mlkem768x25519-sha256"}); got != StatusPQHybrid {
		t.Errorf("hybrid kex list = %q, want %q", got, StatusPQHybrid)
	}
	if got := SSHKexs([]string{"curve25519-sha256", "diffie-hellman-group16-sha512"}); got != StatusVulnerable {
		t.Errorf("classical kex list = %q, want %q", got, StatusVulnerable)
	}
}

func TestKMSKeyUsage(t *testing.T) {
	tests := map[string]Purpose{
		"ENCRYPT_DECRYPT":     PurposeConfidentiality,
		"KEY_AGREEMENT":       PurposeConfidentiality,
		"SIGN_VERIFY":         PurposeAuthenticity,
		"GENERATE_VERIFY_MAC": PurposeAuthenticity,
	}
	for usage, want := range tests {
		if got := KMSKeyUsage(usage); got != want {
			t.Errorf("KMSKeyUsage(%q) = %q, want %q", usage, got, want)
		}
	}
}
