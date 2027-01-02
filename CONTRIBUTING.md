# Contributing to the ServerNest agent

Thank you for auditing and helping improve the ServerNest agent.

## Security vulnerabilities

**Do not open a public GitHub issue for security bugs.** Follow [`SECURITY.md`](SECURITY.md) to report them
privately via GitHub's **Security -> Report a vulnerability** tab or `security@servernest.io`.

## Bug reports & feature ideas

Please open a GitHub issue with:
- Your agent version (`servernest-agent version`)
- Your Linux distribution and version (`/etc/os-release`)
- Steps to reproduce or what you expected to happen

## Pull requests

This repository is a clean, per-release export from ServerNest's main repository. Because the helper runs as
`root` on customer servers, every change requires an internal security review and multi-distro test run before
release.

For now, **we welcome issues and code reviews, but we do not merge external pull requests directly**. If you
spot a bug or have an improvement in mind, open an issue describing it (small patches or diffs in the issue
are welcome for discussion) and our team will implement, test, and credit you in the release notes.

## Running tests locally

Requirements: Go (the version in `go.mod`) and `make`.

```sh
make lint          # gofmt + go vet ./...
make test          # go test -race -shuffle=on ./...
```

To reproduce a tagged release binary and verify its SHA-256, see [`VERIFY.md`](VERIFY.md).
