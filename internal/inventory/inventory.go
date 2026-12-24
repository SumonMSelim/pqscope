// Package inventory holds the cryptographic asset model and the rules that
// classify each asset's quantum risk. The rules follow AWS's documentation:
// see the comment on each function.
package inventory

import "strings"

// Status says what a quantum computer means for an asset.
type Status string

const (
	StatusVulnerable  Status = "vulnerable"   // classical public-key crypto only
	StatusPQHybrid    Status = "pq-hybrid"    // offers hybrid post-quantum key exchange
	StatusPQ          Status = "pq"           // a post-quantum algorithm (ML-KEM, ML-DSA)
	StatusNotAffected Status = "not-affected" // symmetric crypto, no change needed
	StatusVerify      Status = "verify"       // the configuration does not say: confirm with a probe
)

// Kind is the type of cryptographic asset.
type Kind string

const (
	KindKey         Kind = "key"
	KindCertificate Kind = "certificate"
	KindTLSPolicy   Kind = "tls-policy"
	KindSSHPolicy   Kind = "ssh-policy"
)

// Purpose is the job the crypto does. It decides the order of work: key
// exchange (confidentiality) can be harvested now and decrypted later, so it
// comes before signatures (authenticity).
type Purpose string

const (
	PurposeConfidentiality Purpose = "confidentiality" // key exchange, public-key encryption
	PurposeAuthenticity    Purpose = "authenticity"    // signatures, certificates, MACs
)

// TagPrefix marks the resource tags pqscope reads. Only these are kept, so
// unrelated tags never end up in the inventory.
const TagPrefix = "pqc:"

// Asset is one place where an AWS account uses public-key or symmetric crypto.
type Asset struct {
	Account   string
	Region    string
	Service   string
	Resource  string // ARN, or the service's ID when it has no ARN
	Kind      Kind
	Purpose   Purpose
	Algorithm string // the key spec, key algorithm or policy name, as AWS reports it
	Status    Status
	Detail    string
	Tags      map[string]string // the resource's pqc:* tags
}

// KMSKeySpec classifies an AWS KMS key spec (KeyMetadata.KeySpec).
func KMSKeySpec(spec string) Status {
	switch {
	case strings.HasPrefix(spec, "ML_DSA_"), strings.HasPrefix(spec, "ML_KEM_"):
		return StatusPQ
	case spec == "SYMMETRIC_DEFAULT", strings.HasPrefix(spec, "HMAC_"):
		return StatusNotAffected
	case strings.HasPrefix(spec, "RSA_"), strings.HasPrefix(spec, "ECC_"), spec == "SM2":
		return StatusVulnerable
	}
	return StatusVerify
}

// KMSKeyUsage maps a KMS key usage (KeyMetadata.KeyUsage) to its purpose.
// ENCRYPT_DECRYPT and KEY_AGREEMENT protect secrets; the rest sign or MAC.
func KMSKeyUsage(usage string) Purpose {
	if usage == "ENCRYPT_DECRYPT" || usage == "KEY_AGREEMENT" {
		return PurposeConfidentiality
	}
	return PurposeAuthenticity
}

// CertKeyAlgorithm classifies an ACM or AWS Private CA key algorithm
// (RSA_2048, EC_prime256v1, ML_DSA_65, ...).
func CertKeyAlgorithm(alg string) Status {
	// The SDK documents RSA_2048, but ACM's ListCertificates returns RSA-2048.
	alg = strings.ReplaceAll(alg, "-", "_")
	switch {
	case strings.HasPrefix(alg, "ML_DSA_"):
		return StatusPQ
	case strings.HasPrefix(alg, "RSA_"), strings.HasPrefix(alg, "EC_"), alg == "SM2":
		return StatusVulnerable
	}
	return StatusVerify
}

// TLSPolicy classifies an ELB or API Gateway security policy by name. AWS
// documents that policies with PQ in the name offer hybrid post-quantum key
// exchange, for example ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09 and
// SecurityPolicy_TLS13_1_2_PQ_2025_09.
func TLSPolicy(name string) Status {
	for _, part := range strings.FieldsFunc(name, func(r rune) bool { return r == '-' || r == '_' }) {
		if part == "PQ" {
			return StatusPQHybrid
		}
	}
	return StatusVulnerable
}

// SSHKexs classifies an SSH policy by its key exchange methods. Hybrid ML-KEM
// methods start with "mlkem", for example mlkem768x25519-sha256.
func SSHKexs(kexs []string) Status {
	for _, k := range kexs {
		if strings.HasPrefix(k, "mlkem") {
			return StatusPQHybrid
		}
	}
	return StatusVulnerable
}
