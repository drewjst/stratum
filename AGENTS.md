# Agent Instructions (Ply Dogfooding)

This repository dogfoods **Ply** to manage its own invariants, ADRs, and specs.

- Before modifying code in `crates/`, run:
  ```bash
  cargo run -q -p ply-docs -- context --for <target-files>
  ```
- Do **not** weaken or edit `kind: invariant` or `kind: contract` docs under `docs/invariants/` without explicit human approval.
- Before finishing any change, run the single check entry point. It runs rustfmt, clippy, crate layering, tests, rustdoc, and `ply check --strict`, and CI runs the same script:
  ```bash
  scripts/check.sh
  ```
- Do not silence a failing lint with `#[allow(...)]`; `allow_attributes` denies it. Fix the code. Where an exception is intended, use `#[expect(..., reason = "...")]`.
- A new crate needs an entry in `scripts/check-layering.sh` that states which sibling crates it may depend on.
- If you intentionally changed an anchored symbol and confirmed the doc still holds, update `.ply/anchors.lock` with `cargo run -q -p ply-docs -- ack`.
