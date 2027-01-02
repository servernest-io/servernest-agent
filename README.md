# ServerNest agent

This is the program that ServerNest installs on your Linux server. It is open source so you can read exactly
what runs there, build it yourself, and check that it is the same program you installed.

ServerNest (https://servernest.io) is a dashboard for managing your own Linux servers and PHP sites. The
dashboard and the API are not in this repository; only the part that runs on your server is.

## What it is

Two programs, both in `bin/servernest-agent`:

- **The agent** (`servernest-agent`, runs as its own unprivileged user). It keeps one outgoing, encrypted
  connection to ServerNest. Your server opens no ports for it.
- **The root helper** (`servernest-helper.service`). It is the only part that runs as root. It does a fixed list
  of actions, and only when the request carries a valid ServerNest signature. There is no remote shell: the
  dashboard can't send it commands of its own.

Where to look (see [ARCHITECTURE.md](ARCHITECTURE.md) for a 5-minute security audit guide):

| Folder | What is in it |
|---|---|
| `cmd/servernest-agent` | the program's entry point and static helper action allowlist |
| `internal/agent` | the outbound connection, metrics/health reports and forwarding signed requests |
| `internal/helper` | the root helper: every action it can do, each with its own checks |
| `internal/ops` | Ed25519 signature verification and replay journal |
| `packaging` | the installer, the hardened systemd units and the release public key |

## Build and verify it

```
sh build.sh VERSION COMMIT
```

`VERSION` and `COMMIT` are in the `RELEASE` file. You need `make` and Go (any version: Go downloads and checks
the exact one named in `go.mod`). To also build `.deb` and `.rpm` packages locally, run:

```
sh packaging/build-packages.sh dist VERSION bin/servernest-agent
```

Every `v*` tag automatically builds and attaches the Linux `amd64` static binary, `.deb`, `.rpm`, and `SHA256SUMS`
to the GitHub Release (see `.github/workflows/verify.yml`). See [VERIFY.md](VERIFY.md) to compare your build with
`/usr/bin/servernest-agent` and the signed release on `pkg.servernest.io`.

Release history is in [CHANGELOG.md](CHANGELOG.md).

## Reporting a security problem

See [SECURITY.md](SECURITY.md). Please don't open a public issue for it.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Issues are welcome: bugs, questions and ideas. We don't merge external
pull requests directly yet, because every change to code that runs as root needs an internal security review;
describe the change in an issue and we'll write it. This repository is updated with each agent release,
exported from ServerNest's main repository.

## Licence

Apache License 2.0, see [LICENSE](LICENSE) and [NOTICE](NOTICE).
