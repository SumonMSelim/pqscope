# Security policy

## Report a vulnerability

Do not open a public issue, pull request or discussion for a security problem.

Use GitHub private vulnerability reporting: the **Report a vulnerability** button on the [Security tab](https://github.com/SumonMSelim/pqscope/security). Include:

- what the problem is and what an attacker can do with it,
- the version or commit,
- steps to reproduce, a proof of concept or logs, if you have them.

## What happens next

- I acknowledge your report within 5 working days.
- I confirm or reject the problem and tell you my plan within 14 days.
- I fix confirmed problems and publish an advisory. I aim to disclose within 90 days of your report, and earlier if a fix ships earlier. We agree on the date together.
- I credit you in the advisory unless you ask me not to.

## Supported versions

Only the latest release gets security fixes.

| Version | Supported |
| ------- | --------- |
| Latest release | Yes |
| Older releases | No |

## Scope

In scope: the code, the container image, the IAM policies and the guardrail policies in this repository.

Out of scope:

- a problem in an AWS service itself (report it to [AWS](https://aws.amazon.com/security/vulnerability-reporting/))
- a problem in a dependency that does not depend on how pqscope uses it (report it upstream)
- findings that need a compromised host or AWS administrator access to begin with

A wrong rating, such as a classical policy marked post-quantum, is a security problem here. Report it privately too.

## Running pqscope safely

- Give it only the read-only policy in [`iam/pqscope-read.json`](iam/pqscope-read.json).
- Mount `~/.aws` read-only, as the examples do.
- Treat the CBOM as internal data. It lists your account IDs, resource names and weak spots.

## Safe harbor

I will not take legal action against good-faith research under this policy. In return, please:

- avoid harm to users and their data
- stop testing once you have proof
- not access more data than you need
- give me enough time to fix the problem before you disclose it
