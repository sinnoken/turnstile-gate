# Development and testing

For people changing the code or sending a PR. To just build the binary or image, see [README Building](../../README.md#building).

## Principles

- A single `main.go` using only the Go standard library; no third-party packages.
- Documentation and code comments are in English. The verification page itself is in Traditional Chinese.
- A change in behavior updates the matching document in the same commit (see [Documentation](#documentation)).

## Commands

```bash
go vet ./...
go test ./...                              # needs no environment variables
go test -run TestSafeNext -v ./...         # a single test
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o /dev/null .   # the router's target architecture
```

`go test -race` needs cgo; leave it to CI if there is no local C compiler.

`main.go`, `Dockerfile` and `README.md` use CRLF line endings; keep them when editing. For the gofmt check, convert to an LF copy first:

```bash
tr -d '\r' < main.go > /tmp/x.go && gofmt -l /tmp/x.go
```

## CI

`.github/workflows/build.yml`:

| job | What it does |
|---|---|
| `test` | `go vet`, `go test -race`, `govulncheck`, build |
| `image` | Multi-arch image pushed to GHCR (`main` → `:latest`; `v*` tag → versioned image) |
| `routeros-tar` | tar files for RouterOS import for `arm64`, `armv7` and `amd64` |
| `release` | Creates a Release with the tar files and SHA-256 checksums, only on `v*` tags |

A weekly scheduled rebuild picks up fixes in Go and the base image. Actions are pinned to full commit SHAs (version in a comment) and updated weekly by dependabot.

When upgrading Go, change `go.mod` and `golang:<version>-alpine` in the `Dockerfile` together. Go only maintains the two latest major versions; standard library vulnerabilities in older ones make `govulncheck` fail.

## Verification page

The CSS and JS of the verification page are embedded in the template in `main.go`. Check them in a real browser in both light and dark mode; curl does not reveal styling errors. The heading font `fonts/gate-heading.woff2` is a subset containing only the heading characters, so **changing the heading text requires regenerating the subset** (license in `fonts/OFL.txt`).

## Documentation

User documentation is `README.md` and `docs/`; developer documentation is `docs/dev/`. Keep the two apart: user documents do not contain development process or plans.

Each kind of specification is written in one document only ([index](../README.md)); the others summarize it in a sentence and link to the section, without repeating numbers or details.

| Document | Rule |
|---|---|
| `README.md` | Environment variables are described only in the "Configuration" table, which must match `main.go` (`TestReadmeEnvVars` compares them); other documents and example files only hold example values and link to it |
| `docs/blocking.md` | Numbers and rules about blocking are written only here |
| `docs/security.md` | Trade-offs and reasons only; link to `blocking.md` for behavior and to the deployment documents for steps |
| `docs/deploy-mikrotik.md` | RouterOS commands are written only here (matching `deploy/mikrotik-gate.rsc`); does not restate gate behavior or variable semantics |
| `docs/cert-sync-dsm.md` | Merging and pushing certificates is described only here |
| `docs/dev/development.md` | The development process is described only here |
| `docs/dev/plan.md` | Plans only, no current behavior; finished items move to the matching specification and are removed from the plan |
| `docs/dev/decoy.md` | Design of the decoy only; links to `blocking.md` sections for blocking |
| `docs/images/` | Verification page screenshots used in the README; retake them when the page changes |

- A new document is added to the index in the same commit.
- When renaming a heading, update the links to it (GitHub anchors are generated from headings).
