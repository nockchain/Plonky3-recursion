# Plonky3 recursion remediation status

## Scope

This repository is the recursive-proof substrate pinned by Nockchain AI-PoW. A malicious miner can choose prover witnesses and proof metadata, so verifier-owned data must be bound by public inputs, verifier-key digests, preprocessed commitments, or typed metadata gates before any recursive proof is accepted.

## Release status

PASS for the remediated AI-PoW recursion scope at these commits:

- `cbc3a15` — Bind verifier-owned recursion witnesses
- `12c05f2` — Harden recursive proof metadata validation
- `e5a3838` — Harden recursive Tip5 MMCS proving
- `58351c6` — Count recompose coefficient reads before NPO preprocessing
- `804e550` — Decompose D1 MMCS extension leaves with fresh limbs
- `4408be2` — Format Tip5 recursion modules
- `74dd341` — Harden recursive lookup terminal shape

## Remediated invariants

### Verifier-owned witness binding

Compile-time constants, standard recompose coefficients, recursive challenger `sample_ext` coefficients, public inputs, and serialized table metadata are verifier-owned. Proof metadata cannot choose these values without a verifier-side binding failure.

Covered boundaries:

- `circuit-prover/src/air/const_air.rs`
- `circuit-prover/src/batch_stark_prover.rs`
- `circuit-prover/src/batch_stark_prover/recompose.rs`
- `circuit-prover/src/common.rs`
- `circuit/src/circuit.rs`
- `circuit/src/builder/circuit_builder.rs`
- `circuit/src/ops/recompose.rs`
- `recursion/src/challenger/circuit.rs`

### Malformed proof metadata gates

Malformed caps, non-power-of-two caps, over-tall caps, invalid FRI schedules, bad public-binding lanes, zero serialized row counts, zero NPO lanes, and tampered `stark_common` row metadata return typed verifier errors instead of panics or silent shape truncation.

Covered boundaries:

- `recursion/src/pcs/mmcs.rs`
- `recursion/src/pcs/fri/targets.rs`
- `recursion/src/pcs/fri/verifier.rs`
- `recursion/src/types/proof.rs`
- `circuit-prover/src/batch_stark_prover/packing.rs`

### Batch lookup terminal shape

A batch proof's lookup-terminal vector must have exactly one entry per AIR instance, and an instance carries a terminal iff it declares lookups. Both are checked before challenge generation and before recursive verifier construction, so a proof cannot drop the terminal of an instance whose lookups would not balance, nor add a terminal for a lookup-free instance to cancel another's. The cross-AIR check then requires the present terminals to sum to zero.

Covered boundaries:

- `recursion/src/generation.rs`
- `recursion/src/types/proof.rs`
- `recursion/src/verifier/batch_stark.rs`
- `recursion/src/traits/recursive.rs`

### Tip5 recursion and MMCS binding

The recursive Tip5 table uses the canonical Goldilocks width-16, rate-10, 5-round permutation profile. Tip5 transcript behavior, MMCS digest-width packing, D=1 extension-opened leaf hashing, and pure-query soundness profile checks are covered by permanent tests.

Covered boundaries:

- `tip5-circuit-air/src/air_circuit.rs`
- `circuit/src/ops/tip5_perm/*`
- `circuit-prover/src/batch_stark_prover/tip5.rs`
- `circuit-prover/src/config.rs`
- `recursion/src/pcs/mmcs.rs`
- `recursion/src/backend/fri.rs`

### AI-PoW acceptance boundary

AI-PoW compact recursion rejects statement-public-input drift and preserves the fixed recursive-verifier stack through Nockchain package tests against its exact-commit-pinned fork dependency. No local Cargo patch configuration is required.

Covered boundaries:

- `ai-pow-zk`
- `ai-pow`
- `ai-pow-jets`
- `ai-pow-miner`

### Shape-only verifier setup

Structural proof descriptors preserve genuine target-allocation order and the native scalar or packed MMCS representation. Circuit metadata planning uses each registered table plugin's logical row accounting and the same optimized ALU layout as ordinary proving. The shape and genuine-proof entry points share recursive metadata verification and real preprocessing commitments.

Verifier-only projection preserves common bindings and lookup descriptors without copying witness columns or PCS prover trees. Canonical verifier setup does not execute a main witness, grind a mining ticket, or manufacture a dummy proof.

## Validation

### Current focused gates

The Tip5 package ships its five-round golden vectors at `tip5-circuit-air/tests/fixtures/tip5_5round_golden_kat.txt`; tests do not require a sibling Nockchain checkout. Run the fork gates from this workspace:

```text
cargo +nightly-2026-04-03 test --release -j 1 -p p3-recursion --test tip5_mmcs -- --test-threads=1
cargo +nightly-2026-04-03 test --release -j 1 -p p3-recursion --test fri test_fri_verifier_rejects_ -- --test-threads=1
cargo +nightly-2026-04-03 test --release -j 1 -p p3-recursion --test preprocessing test_batch_verifier_rejects_ -- --test-threads=1
cargo +nightly-2026-04-03 test --release -j 1 -p p3-circuit-prover --lib validate_rejects_ -- --test-threads=1
cargo +nightly-2026-04-03 test --release -j 1 -p p3-circuit-prover --lib verify_all_tables_rejects_ -- --test-threads=1
cargo +nightly-2026-04-03 test --release -j 1 -p p3-circuit-prover --test manifest -- --test-threads=1
cargo +nightly-2026-04-03 test --release -j 1 -p p3-tip5-circuit-air --lib -- --test-threads=1
```

Run the Nockchain compatibility gates from its workspace, using the committed dependency revision without a local override:

```text
cargo +nightly-2026-04-03 test --release -j 1 -p ai-pow-jets --test historical_compatibility -- --test-threads=1
cargo +nightly-2026-04-03 test --release -j 1 -p ai-pow-miner --features node --lib dense_partial_chunk_proofs_follow_cutover_and_rebuild_cross_version_cache -- --test-threads=1
cargo +nightly-2026-04-03 test --release -j 1 -p ai-pow-zk --features recursion --lib compact_batch_recursive_certificate_round_trip_for_test_pearl -- --ignored --test-threads=1
cargo +nightly-2026-04-03 test --release -j 1 -p ai-pow-zk --features recursion --lib recursive_certificate_rejects_outer_ -- --test-threads=1
```

The genuine proof checks complement shape and serialized-context comparisons: serialization alone does not capture every in-memory lookup constraint. They do not qualify production-difficulty mining, all production geometries, or a deployed network.

### Historical suite results

These receipts retain their original source scope; they are not results for later fork revisions.

The three-package Plonky3 suite at `74dd341` recorded `300 passed (30 suites)`, including three lookup-terminal shape cases beyond the `297` recorded at `4408be2`.

Previously recorded Nockchain package runs:

- `ai-pow-zk`: `467 passed (4 suites, 7 ignored)`
- `ai-pow`: `361 passed (18 suites, 12 ignored)`
- `ai-pow-jets`: `16 passed (2 suites, 15 ignored)`
- `ai-pow-miner --lib`: `138 passed (1 suite, 9 ignored)`

## Residual assumptions

These gates do not replace a formal proof-system soundness proof. The recursion stack still relies on the external assumptions behind the configured STARK, FRI, MMCS, field-extension, and canonical Tip5 permutation parameters.
