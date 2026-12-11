## What this changes

<!-- One or two sentences. What and why, not how. -->

## Linked issue

<!-- Closes #123 -->

## Type

- [ ] Bug fix
- [ ] New check or flag
- [ ] Documentation
- [ ] Refactor (no behavior change)

## Checklist

- [ ] One change, one pull request.
- [ ] The gate passes locally:
      `cargo fmt --check` ·
      `cargo clippy --all-targets -- -D warnings` ·
      `cargo test` ·
      `cargo build --release`
- [ ] New or changed logic has a test that fails if it breaks.
- [ ] A new check carries a proof, probes nothing blind, and stays silent on a
      decoy (no false positives).
- [ ] No `TODO`, no commented-out code, no debug prints left behind.
- [ ] No secrets, engagement output, or third-party hostnames added.

## Notes for the reviewer

<!-- Anything subtle: a trade-off, a follow-up, a case you could not test. -->
