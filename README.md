# pqscope

**Find where your cloud still uses quantum-vulnerable cryptography, rank it, and verify the fixes.**

<p>
  <a href="https://github.com/SumonMSelim/pqscope/actions/workflows/test.yml"><img alt="Test" src="https://img.shields.io/github/actions/workflow/status/SumonMSelim/pqscope/test.yml?style=for-the-badge&label=Test"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/SumonMSelim/pqscope"><img alt="OpenSSF Scorecard" src="https://img.shields.io/ossf-scorecard/github.com/SumonMSelim/pqscope?style=for-the-badge&label=Scorecard"></a>
  <img alt="Go 1.27" src="https://img.shields.io/badge/Go-1.27-00ADD8?style=for-the-badge&logo=go&logoColor=white">
  <a href="https://github.com/SumonMSelim/pqscope/pkgs/container/pqscope"><img alt="Image on ghcr.io" src="https://img.shields.io/badge/image-ghcr.io-2496ED?style=for-the-badge&logo=docker&logoColor=white"></a>
  <a href="LICENSE"><img alt="License: Apache 2.0" src="https://img.shields.io/badge/license-Apache_2.0-blue?style=for-the-badge"></a>
</p>

<p>
  <a href="#quick-start">Quick start</a> ·
  <a href="#commands">Commands</a> ·
  <a href="#what-it-checks">What it checks</a> ·
  <a href="#guardrails">Guardrails</a> ·
  <a href="#permissions">Permissions</a> ·
  <a href="#limits">Limits</a> ·
  <a href="#contributing">Contributing</a> ·
  <a href="#security">Security</a>
</p>

pqscope starts with AWS. It reads KMS keys, certificates and the TLS and SSH policies on your endpoints, rates each one, and writes a CycloneDX 1.6 Cryptographic Bill of Materials (CBOM). Then it ranks what it found, tracks progress month to month, and checks what an endpoint really negotiates.

- **Read-only.** It never changes a resource, and the IAM policy lists every call it makes.
- **Never silent.** If an account, Region or service cannot be read, it says so and exits with status 1.
- **Standard output.** The CBOM is CycloneDX 1.6, so other tools can read it.

It is the companion tool to the article series [Post-Quantum Readiness on AWS](https://www.sumonselim.com/pqc-aws-part1-strategy-and-framework/). Other clouds, Kubernetes and virtual machines come later.

## Quick start

You need Docker and an AWS profile with the [read-only policy](iam/pqscope-read.json).

```sh
docker run --rm -v ~/.aws:/home/nonroot/.aws:ro -e AWS_PROFILE=my-profile \
  -v "$PWD":/out ghcr.io/sumonmselim/pqscope aws discover -o /out/inventory.cbom.json
```

The image is built for amd64 and arm64. The examples below use the short name `pqscope`. Tag the image with `docker tag ghcr.io/sumonmselim/pqscope pqscope`, or build it yourself with `make image`.

## Commands

| Command | What it does | Needs AWS access |
| :-- | :-- | :-- |
| [`aws discover`](#discover) | Builds the inventory and writes the CBOM | Yes, read-only |
| [`prioritize`](#prioritize) | Ranks the CBOM into a backlog and a risk register | No |
| [`scorecard`](#scorecard) | Compares two CBOMs and prints a monthly scorecard | No |
| [`probe`](#probe) | Checks what TLS endpoints really negotiate | No, only network access |

### Discover

Reads every enabled Region, or the ones you list. With `-org-role`, it scans every active account in the AWS Organization.

Flags:

| Flag | Default | Meaning |
| :-- | :-- | :-- |
| `-profile` | standard credential chain | AWS profile to use |
| `-regions` | every enabled region | Comma-separated list, for example `eu-west-1,us-east-1` |
| `-org-role` | none | Scan every active account in the AWS Organization by assuming this role in each one |
| `-o` | none | Write a CycloneDX 1.6 CBOM to this file |
| `-concurrency` | 8 | Parallel collectors |

The terminal output lists every `vulnerable` and `verify` asset, then a count per service. The CBOM holds every asset. pqscope's own fields are component properties named `pqscope:*`, and each resource's `pqc:*` tags are kept as `pqscope:tag:<key>`. Other tags are never read into the CBOM.

### Prioritize

`prioritize` reads the CBOM offline and prints a backlog, most urgent first:

```sh
docker run --rm -v "$PWD":/out pqscope prioritize -in /out/inventory.cbom.json -csv /out/register.csv
```

It uses two tags on each resource (on a load balancer, they apply to its listeners):

| Tag | Example | Meaning |
| :-- | :-- | :-- |
| `pqc:shelf-life` | `10` | Years the data this resource protects must stay secret |
| `pqc:owner` | `payments` | Team that owns the fix |

| Tier | Rule | Target |
| :-- | :-- | :-- |
| P1 | Key exchange or encryption, shelf life of 10 years or more, **or no shelf-life tag** | End of 2027 |
| P2 | Key exchange or encryption, shorter shelf life | End of 2028 |
| P3 | Signatures and certificates | Their own track |

The 10-year line is the EU PQC roadmap's "high risk" definition. A missing tag counts as high risk until the owner sets it. `-csv` also writes a risk register with empty `decision` and `review_date` columns for owners to fill in.

If any account, region or service could not be read, pqscope still prints and writes what it found, lists what failed, and exits with status 1. An incomplete inventory should never look complete.

### Scorecard

`scorecard` compares this month's CBOM with last month's and prints a Markdown table, ready to paste into an update:

```sh
docker run --rm -v "$PWD":/out pqscope scorecard -in /out/2027-01.cbom.json -prev /out/2026-12.cbom.json
```

It shows the post-quantum share overall and per tier, how many open items have an owner and a shelf life, and what was fixed, newly found or regressed since the last scan. Symmetric-only assets are left out. It exits with status 1 if anything that was post-quantum is classical now, so a scheduled job can alert on drift. Without `-prev` it prints the totals only.

### Probe

`probe` connects to TLS endpoints twice: as a modern client that offers hybrid ML-KEM first, and as a classical-only client. It shows what the endpoint really negotiates, and whether older clients still connect after a change:

```sh
docker run --rm pqscope probe kms.eu-west-1.amazonaws.com my-alb-123.eu-west-1.elb.amazonaws.com:443
```

| Flag | Default | Meaning |
| :-- | :-- | :-- |
| `-timeout` | 10s | Timeout per handshake |
| `-insecure` | false | Skip certificate checks. Only handshake parameters are read, no data is sent |

It exits with status 1 if any target did not negotiate post-quantum key exchange, so a rollout script can stop on it. The modern client sets its groups explicitly, so a `GODEBUG=tlsmlkem=0` setting cannot turn it classical.

## What it checks

| Service | What it reads | How it rates it |
| :-- | :-- | :-- |
| KMS | Key spec of every key | `ML_DSA_*`, `ML_KEM_*`: pq. `SYMMETRIC_DEFAULT`, `HMAC_*`: not affected. RSA, ECC, SM2: vulnerable |
| ACM | Key algorithm of every certificate, of every key type | RSA and EC: vulnerable |
| AWS Private CA | Key and signing algorithm of every CA | `ML_DSA_*`: pq. RSA and EC: vulnerable |
| ELB (ALB, NLB) | Security policy of every TLS listener | `PQ` in the policy name: pq-hybrid. Otherwise vulnerable |
| API Gateway | Security policy of REST APIs and custom domains | `PQ` in the policy name: pq-hybrid. Otherwise vulnerable |
| Transfer Family | SSH key exchanges of each server's policy | Any `mlkem*` key exchange: pq-hybrid. Otherwise vulnerable |
| CloudFront | Viewer security policy | verify: AWS documents hybrid ML-KEM for TLS 1.3 viewers, but not per policy |
| CloudFront public keys | Key type of each key that verifies signed URLs and cookies | RSA and EC: vulnerable (AWS supports only RSA 2048 and ECDSA 256) |
| IAM Roles Anywhere | CA key of each trust anchor, from its certificate or its Private CA | `ML_DSA_*`: pq. RSA and EC: vulnerable. CA in another account: verify |
| Amazon Cognito | Every user pool | vulnerable: AWS documents that Cognito signs tokens with RS256 |

The rules come from AWS's documentation. AWS says ELB and API Gateway policies "with PQ in their names" offer hybrid post-quantum key exchange. For Transfer Family, pqscope reads the policy's key exchanges from the API, so new policies need no code change.

Statuses:

- `vulnerable`: classical public-key crypto only.
- `pq-hybrid`: offers hybrid post-quantum key exchange (for example `X25519MLKEM768`).
- `pq`: a post-quantum algorithm.
- `not-affected`: symmetric crypto, such as AES-256.
- `verify`: the configuration does not say. Confirm with a TLS handshake.

## Guardrails

pqscope finds problems after they ship. These stop them earlier:

- [`policies/checkov/`](policies/checkov): [Checkov](https://www.checkov.io/) custom policies that fail a Terraform change when a TLS listener, Transfer Family server or API Gateway custom domain uses a non-PQ policy. Run them with `checkov -d . --external-checks-dir policies/checkov`.
- [`policies/config/transfer-pq.guard`](policies/config/transfer-pq.guard): an AWS Config custom policy rule (Guard) for Transfer Family servers. For load balancer listeners and API Gateway domains, use the managed rules `elbv2-predefined-security-policy-ssl-check` and `apigateway-domain-name-tls-check` with only the PQ policies as the allowed list.

Security Hub controls ELB.17 and APIGateway.11 accept classical TLS 1.3 policies, so passing them does not mean post-quantum.

## Permissions

- [`iam/pqscope-read.json`](iam/pqscope-read.json): read-only actions pqscope calls in each account.
- [`iam/pqscope-org.json`](iam/pqscope-org.json): only for `-org-role`. Lets the caller list accounts and assume the scan role (named `PqscopeRead` in the example) in each member account.

## Limits

- Tags come from the Resource Groups Tagging API, which only returns tagged resources.
- Endpoints only show what they offer. Whether your clients actually negotiate post-quantum key exchange with AWS is in CloudTrail (`tlsDetails.keyExchange`). [Part 2 of the series](https://www.sumonselim.com/pqc-aws-part2-discover/) has the Athena query.
- HTTP and WebSocket APIs in API Gateway support only `TLS_1_2`, so there is nothing to inventory.
- NLB TCP listeners that pass TLS through to targets are not covered: the targets decide.
- Amazon Cognito offers no other token signing algorithm, so a user pool stays vulnerable until AWS adds one. The finding records the dependency.
- Global services are called in `us-east-1`, so GovCloud and China partitions are not supported yet.

## Development

```sh
make ci     # lint and test, in Docker
make image  # build the image as pqscope
```

Every target runs in Docker. Nothing is installed on the host.

Releases: run the **Release** workflow from `main` and pick patch, minor or major. It runs the tests, pushes `ghcr.io/sumonmselim/pqscope:<version>` and `:latest` with an SBOM and build provenance, then creates the GitHub release. A failed build leaves no tag.

## Contributing

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md) before you open an issue or a pull request.

## Security

Do not open a public issue for a security problem. Use private vulnerability reporting on the Security tab. See the [security policy](SECURITY.md).

## License

[Apache License 2.0](LICENSE).
