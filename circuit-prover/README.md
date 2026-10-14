# p3-circuit-prover

A batch-STARK prover and verifier for circuits built with `p3-circuit`, generic
over the base field and cryptographic permutation. Each circuit table is proven
as an AIR under a single shared commitment.

Key items:

- `BatchStarkProver` — proves and verifies all circuit tables from a `p3-circuit` runner's `Traces`
- `config::{babybear_config, koalabear_config, goldilocks_config}` — field-specific `StarkConfig` builders
- `air` — the per-table AIRs (Const, Public, ALU, Poseidon, …)
- `ConstraintProfile` — per-table constraint-degree accounting
- `batch_stark_prover::CircuitProofLayout` — plans logical table counts, effective packing, extension tags, and ordered NPO metadata from a compiled circuit
- `GoldilocksTip5BatchStarkProofMetadata::from_layout` / `GoldilocksBlake3BatchStarkProofMetadata::from_layout` — binds that layout to genuinely committed `CommonData` without constructing a proof
- `CircuitProverData::clone_verifier_only` — borrows and clones only verifier common data, retaining lookup descriptors in memory while omitting raw columns, schedule caches, and preprocessing PCS trees; the original remains usable for proving

`TableProver::plan_table_entry` records each plugin's real logical-row and lane
convention. Tip5 uses permutation-operation counts, not lookup-table physical
heights. Count-only Tip5 preprocessing builds the fixed lookup table and round
selectors directly, then preserves the existing circuit-index and multiplicity
assembly. No circuit runner, MAIN witness, or prover is used for setup metadata.

Part of [Plonky3-recursion](https://github.com/Plonky3/Plonky3-recursion), dual-licensed under MIT and Apache 2.0.
