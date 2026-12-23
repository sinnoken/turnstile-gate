# Development and testing

For people building it themselves, changing the code or sending a PR.

## Principles

- A single `main.go` using only the Go standard library; no third-party packages. The verification page lives in `web/`.
- Documentation and code comments are in English. The verification page itself is in Traditional Chinese.
- A change in behavior updates the matching document in the same commit (see [Documentation](#documentation)).

## Commands

Run these before committing code; `gofmt`, `vet`, the tests and the arm64 build must all pass:

```bash
gofmt -l .                                 # must print nothing
go vet ./...
go test ./...                              # needs no environment variables
go test -run TestSafeNext -v ./...         # a single test
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o /dev/null .   # the router's target architecture
```

`go test -race` needs cgo; leave it to CI if there is no local C compiler.

All text files use LF, on Windows too (`.gitattributes`).

When the handler, listener, blocking or blocklist changes, also test end to end: start the gate in HTTP mode (no certificate) and use `curl` to check the affected cases, for example that a mismatched `Host` returns `421`, the verification page returns `200` with its security headers, and `/blocklist.json` returns valid JSON.

## Building

```bash
# Local
CGO_ENABLED=0 go build -ldflags="-s -w" -o turnstile-gate .

# Multi-arch image
docker buildx build --platform linux/amd64,linux/arm64,linux/arm/v7 -t turnstile-gate .

# tar for RouterOS
docker buildx build --platform linux/arm64 -o type=docker,dest=turnstile-gate-arm64.tar .
```

## CI

Pushes to `main` make GitHub Actions publish `ghcr.io/sinnoken/turnstile-gate:latest`. To release, run `gh release create vX.Y.Z --target <full SHA> --notes-file <file>`. The `v*` tag it creates also publishes a versioned image (e.g. `:1.0.0`, useful for [rolling back](../deploy-mikrotik.md#rolling-back)) and attaches tar files that RouterOS can import directly for `arm64`, `armv7` and `amd64`, plus SHA-256 checksums, to the [Release](https://github.com/sinnoken/turnstile-gate/releases). A tag pushed without a Release makes the `release` job fail.

`.github/workflows/build.yml`:

| job | What it does |
|---|---|
| `test` | `gofmt`, `go vet`, `go test -race`, `govulncheck` (with the Go version from `go.mod`), build |
| `image` | Multi-arch image pushed to GHCR (`main` → `:latest`; `v*` tag → versioned image) |
| `routeros-tar` | tar files for RouterOS import for `arm64`, `armv7` and `amd64`, only on `v*` tags or when started manually |
| `release` | Attaches the tar files and SHA-256 checksums to the existing Release with `gh release upload`, only on `v*` tags; does not touch its notes |

Changes only in documentation do not trigger a build, except `docs/configuration.md`, which a test reads. A newer push to the same branch cancels the build still running; tag builds are never cancelled.

A weekly scheduled rebuild picks up fixes in Go and the base image. Actions are pinned to full commit SHAs (version in a comment) and updated weekly by dependabot.

When upgrading Go, change `go.mod` and `golang:<version>-alpine` in the `Dockerfile` together. Go only maintains the two latest major versions; standard library vulnerabilities in older ones make `govulncheck` fail.

## Verification page

The verification page is `web/gate.html`, a Go `html/template` that contains its own CSS and JS and is embedded into the binary at build time. `servePage` in `main.go` passes it `SiteKey`, `Next` (where to return to) and `Err` (the last attempt failed); changing only the looks does not touch `main.go`.

Rebuild after every change and check the page in a real browser in both light and dark mode; curl does not reveal styling errors.

### Changing the heading

The heading font `web/fonts/gate-heading.woff2` is a subset containing only the characters of the heading (license in `web/fonts/OFL.txt`); any other character falls back to a system font.

1. Edit the `<h1>` in `web/gate.html`.
2. Regenerate the subset (Python 3 standard library only, needs network access to Google Fonts):

   ```bash
   python web/fonts/subset.py
   ```

   It reads the `<h1>`, checks that the font covers every character, and writes `gate-heading.woff2` and `gate-heading.txt`. Commit both; `TestHeadingFontMatchesPage` fails if the heading and `gate-heading.txt` differ.
3. Rename the font URL `/__gate/h.woff2` (the route in `main.go`, `@font-face` in `web/gate.html`, and the endpoint table in `docs/configuration.md`). Browsers cache the font for a year, so returning visitors would otherwise keep the old subset.
4. Rebuild and check the page in a browser in light and dark mode.

## Documentation

User documentation is `README.md` and `docs/`; developer documentation is `docs/dev/`. Keep the two apart: user documents do not contain development process or plans.

Each kind of specification is written in one document only ([index](../README.md)); the others summarize it in a sentence and link to the section, without repeating numbers or details.

| Document | Rule |
|---|---|
| `README.md` | Introduction and quick start only; details go to the documents it links to |
| `docs/configuration.md` | Environment variables are described only here, and the table must match `main.go` (`TestConfigDocEnvVars` compares them); other documents and example files only hold example values and link to it |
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
