# Documentation index

## For users

| Document | Covers |
|---|---|
| [`README.md`](../README.md) (repository root) | Introduction and manual: what it is, how it works, quick start, limitations |
| [`configuration.md`](configuration.md) | **Environment variables** and endpoints |
| [`blocking.md`](blocking.md) | Blocking behavior: events, durations, repeat offender window, block table limits and eviction, blocklist JSON, log levels and messages, looking up and unblocking |
| [`security.md`](security.md) | Security model and trade-offs: what it stops and what it does not, recommended layers, security details, FAQ |
| [`deploy-mikrotik.md`](deploy-mikrotik.md) | MikroTik RouterOS deployment and operation: import, certificate, rate limiting, router side of the blocklist, updating and rolling back the image, rotating `GATE_KEY`, troubleshooting, removal |
| [`cert-sync-dsm.md`](cert-sync-dsm.md) | Pushing certificates automatically from Synology DSM (`deploy/dsm-push-cert.sh`) |

Example files: [`deploy/docker-compose.yml`](../deploy/docker-compose.yml), [`deploy/mikrotik-gate.rsc`](../deploy/mikrotik-gate.rsc).

## For developers

Not needed to run the gate; these are in [`dev/`](dev/).

| Document | Covers |
|---|---|
| [`dev/development.md`](dev/development.md) | Building, development and testing: principles and prohibitions, commands, line endings, CI, Go version, verification page font, documentation rules |
| [`dev/plan.md`](dev/plan.md) | Development plan: unfinished work and acceptance criteria |
| [`dev/decoy.md`](dev/decoy.md) | Design of the decoy login page (optional) |
