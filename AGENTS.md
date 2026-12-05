# AGENTS.md

## Philosophy

Feron ID welcomes the use of AI-assisted development. We care about the quality, integrity, and maintainability of our work, not how it was produced.

AI is a tool, not a substitute for ownership. Human contributors are responsible for the work they submit, regardless of how much of it was generated.

## Ownership

Contributors are expected to:

- Review and understand the changes they submit.
- Understand the architectural decisions and tradeoffs made.
- Be able to explain, defend, and maintain their contributions.
- Verify correctness rather than assume it.
- Acknowledge uncertainty and raise concerns openly.

These expectations apply equally to AI-generated and handwritten code.

## Engineering Principles

- Prefer simplicity over cleverness.
- Favor open standards and interoperability.
- Treat privacy and security as foundational requirements.
- Avoid unnecessary dependencies and abstractions.
- Make changes that are focused, intentional, and easy to review.
- Document non-obvious decisions and their rationale.
- Test behavior, not just implementation details.

## Working with Agents

When contributing through an AI agent:

- Read and understand the existing code before making changes.
- Respect established conventions and architectural boundaries.
- Do not silently introduce dependencies or significant architectural changes.
- Do not conceal failing tests, incomplete implementations, or known limitations.
- Communicate assumptions, uncertainties, and meaningful tradeoffs.
- Leave the codebase in a state that another contributor can understand and maintain.

Agents should support informed human decisions, not make consequential decisions on behalf of contributors or the cooperative.

## Repository-Specific Guidance

### What Anchor does

Anchor is Feron ID's early-stage distributed ledger for portable identity. It
gives services a shared, consensus-backed record of identity and authority.
Signed events create identities, rotate control keys, authorize or revoke device
and assertion keys, commit or revoke credentials, and deactivate identities.
CometBFT orders transactions and `anchord` runs Anchor's ABCI application.

### Where to work

This is a Rust 2024 Cargo workspace. Crates live under `crates/` and use
`anchor-*` package names.

| Crate directories | Responsibility |
| --- | --- |
| `identity`, `codec` | Identity events, signing and authorization, state transitions, and canonical binary encoding |
| `state` | Ledger-wide transaction application, including duplicate inception and unknown identity checks |
| `commitment`, `proof`, `storage` | Jellyfish Merkle tree configuration and heights, state proof verification, and redb persistence of state and event history |
| `consensus`, `node` | CometBFT ABCI transaction, block, and query handling, and the `anchord` executable |
| `client`, `did` | Event preparation and submission, RPC and verified reads, and `did:feron` resolution |
| `demo`, `testing` | Demo CLI and shared test helpers |

### Develop and verify

- Run `devenv shell` from the repository root for the Rust toolchain, `just`,
  CometBFT, and shell tooling. See [README.md](README.md) for setup.
- Run `just check` for workspace compilation, formatting checks, and Clippy
  with warnings denied. Run `just test` for the workspace suite. CI runs both
  inside the devenv shell. Use `cargo test -p anchor-identity` for a focused
  run, substituting the package under change.
- Run `just scripts check` after changing scripts. It runs ShellCheck and
  checks shell formatting.
- Run `devenv up` for the local five-node CometBFT devnet. Use
  `just demo --help` and the [demo walkthrough](crates/demo/README.md) to
  exercise node, RPC, and client changes end to end. Devnet state lives under
  `.devenv/state/`.

### Protocol changes

- Keep identity authorization and transition rules in `identity`. Use those
  rules from ledger application and client history replay so they agree on
  which events are valid.
- Treat canonical encodings, signature targets, derived IDs, and commitment
  hashes as protocol surfaces. If a change affects them, explain the
  compatibility impact on existing signed events and committed state. Use
  [canonical vectors](vectors/canonical.json) and their
  [test](crates/identity/tests/vectors.rs) to check byte-level behavior, and
  review any changes to expected bytes or hashes explicitly.
- Preserve the verified read path. The client checks the signed header against
  its trusted chain and verifies existence or absence against the header's
  application hash. A header at height H commits to application state after
  block H−1. History verification replays signed events and compares the
  resulting state with the state already verified by the query.

