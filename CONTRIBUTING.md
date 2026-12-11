# Contributing to Creed

Thanks for helping. This is a small, focused tool, and the bar is "does it make
a finding more correct?" — not "does it add a feature?"

## Before you start

- Open an issue for anything larger than a bug fix, so we agree on the shape
  before you write code.
- One change per pull request. A fix and a refactor are two PRs.
- Security issues go through [`SECURITY.md`](SECURITY.md), never a public issue.

## Build and test

Rust edition 2024, stable toolchain.

```bash
cargo build --release
cargo test
```

The gate a pull request must pass — run all four locally before pushing:

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release
```

CI runs exactly these on every pull request. A red gate is not reviewable.

## Adding or changing a check

A check is only welcome if it proves its finding. The rules:

- **No false positives.** A finding must carry a proof that reproduces it. If a
  page merely reflects your payload, that is not a finding. If a route may not
  exist, do not probe it and hope — the scan stays silent instead.
- **Non-destructive.** Detection only. No writes, no data extraction, no
  destructive payloads. Timing-based probes must bound their delay.
- **Every finding has a `verify` proof** that re-runs later and returns
  `VERIFIED` / `STALE` / `GONE` / `SKIPPED` honestly.
- **Bring a test.** A unit test with the stub transport (`checks_tests.rs`) that
  fails if the logic breaks — one positive case and one decoy that must stay
  silent.

Run the accuracy fixtures (`cargo test accuracy`) — every decoy there must stay
quiet.

## Code style

- Comments explain **why**, never what the next line plainly says.
- Errors are values, not panics. Fail closed: bad input produces nothing, not
  garbage.
- No dead code, no commented-out blocks, no `TODO` scaffolding in a PR.
- Match the surrounding style; do not reformat files you are not changing.

## Commit and pull request

- Branch from `main`.
- Commit messages: `type: short imperative summary` (`fix:`, `feat:`, `docs:`,
  `chore:`, `test:`, `refactor:`). Body explains the *why*.
- Fill in the pull request template. Link the issue. Paste the gate output.
- Keep the diff small and the description plain.

## License

By contributing you agree your work is released under the [MIT License](LICENSE).
