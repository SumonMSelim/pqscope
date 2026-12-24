# Contributing

Read this file before you open an issue or a pull request.

## Report a bug or request a feature

Use the [GitHub issue tracker](https://github.com/SumonMSelim/pqscope/issues). Check for an existing issue first.

Include:

- the command you ran and its output, with account IDs and resource names removed
- the pqscope version (`docker image inspect` or the release tag)
- the AWS service and Region, if the problem is in one collector

## Open a pull request

1. For a big change, such as a new cloud or a new command, open an issue first and agree on the plan.
2. Fork the repository and make your change.
3. Run `make ci`. It runs the linter and the tests in Docker. CI runs the same checks.
4. Open the pull request and watch CI.

## Rules for the code

- **Read-only.** pqscope never changes a resource. A new collector uses only `Describe*`, `Get*` and `List*` calls, and adds them to [`iam/pqscope-read.json`](iam/pqscope-read.json).
- **Never silent.** If a call fails, the asset list says so and the exit status is 1. Do not skip an error to make the output look clean.
- **Rate from the documentation.** A rule that decides whether something is post-quantum cites the AWS page it comes from, in a code comment or the README.
- **Test against real output.** API field values can differ from the API reference. Build test fixtures from a real response when you can.
- **No new dependency** for a few lines of code. Use the standard library and the AWS SDK first.

## Commits

- Use [Conventional Commits](https://www.conventionalcommits.org): `<type>[optional scope]: <description>`. Types: `feat`, `fix`, `docs`, `style`, `refactor`, `perf`, `test`, `chore`, `build`, `ci`, `revert`.
- Write the subject in lower case. Keep it to 72 characters. Do not end it with a period. The body says why.
- The pull request title follows the same rules.
- Do not credit an AI or tool in a commit message or pull request.

## Writing style

- Use short sentences and common words.
- Say the point first, then the reason.
- Do not use em dashes or emoji.
- Use US spelling and sentence case for headings.

## Code of Conduct

Read the [Code of Conduct](CODE_OF_CONDUCT.md). It applies to all project spaces.

## Report a security issue

Do not open a public issue, pull request or discussion. See [SECURITY.md](SECURITY.md).

## License

By contributing, you agree that your contribution is licensed under the [Apache License 2.0](LICENSE), the same license as the project.
