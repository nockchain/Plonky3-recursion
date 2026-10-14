# p3-recursion

Recursive proof verification for Plonky3 STARKs: build a circuit that verifies a
uni-stark or batch-stark proof, so proofs can be aggregated layer by layer.

Key items:

- `prove_next_layer` / `build_and_prove_next_layer` / `build_and_prove_aggregation_layer` — the unified recursion entry points
- `FriRecursionBackend` / `FriRecursionConfig` — the FRI PCS backend for the recursion API
- `verify_batch_circuit`, `verify_p3_uni_proof_circuit` — in-circuit proof verifiers
- `CircuitChallenger` — in-circuit Fiat–Shamir transcript
- `Recursive`, `RecursiveAir`, `RecursivePcs`, `RecursiveMmcs` — the recursion trait family
- `StarkVerifierInputs` / `PublicInputBuilder` and the `*InputsBuilder` types — verifier public-input assembly
- `shape::plan_batch_proof_shape` / `BatchStarkVerifierInputsBuilder::allocate_from_shape` — witness-free target allocation from canonical AIRs, real preprocessing common data, extended degree bits, and native FRI/MMCS geometry
- `verify_p3_batch_metadata_circuit` — attaches the same AIR reconstruction and verifier constraints using `CircuitProofLayout` metadata instead of a proof body

Setup descriptors contain only dimensions, tags, matrix order, and FRI layout.
Actual commitments are computed from canonical preprocessed circuit columns;
proof packing and verification still consume genuine proof values. The planner
targets the non-hiding two-adic PCS used by these setup consumers. Native input
and underlying FRI MMCS instances must match the proving configuration.

Part of [Plonky3-recursion](https://github.com/Plonky3/Plonky3-recursion), dual-licensed under MIT and Apache 2.0.
