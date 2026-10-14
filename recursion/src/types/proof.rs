//! Target structures for STARK proofs in recursive circuits.

use alloc::vec;
use alloc::vec::Vec;
use core::marker::PhantomData;

use p3_batch_stark::common::PreprocessedInstanceMeta;
use p3_batch_stark::proof::OpenedValuesWithLookups;
use p3_batch_stark::{BatchCommitments, BatchOpenedValues, BatchProof, CommonData};
use p3_circuit::CircuitBuilder;
use p3_commit::Pcs;
use p3_field::{ExtensionField, Field, PrimeField64};
use p3_lookup::Lookup;
use p3_uni_stark::{OpenedValues, Proof, StarkGenericConfig, Val};

use crate::Target;
use crate::traits::{Recursive, RecursiveChallenger};

/// Structure representing all the targets necessary for an input proof.
///
/// This contains the circuit representation of a STARK proof, with all
/// commitments, opened values, and the opening proof as targets.
#[derive(Clone)]
pub struct ProofTargets<
    SC: StarkGenericConfig,
    Comm: Recursive<SC::Challenge>,
    OpeningProof: Recursive<SC::Challenge>,
> {
    /// Commitments to trace, quotient chunks, and optional random polynomial
    pub commitments_targets: CommitmentTargets<SC::Challenge, Comm>,
    /// Opened values at evaluation points (zeta, zeta_next)
    pub opened_values_targets: OpenedValuesTargets<SC>,
    /// PCS opening proof
    pub opening_proof: OpeningProof,
    /// Log₂ of the trace domain size
    pub degree_bits: usize,
}

/// Structure representing all the targets necessary for a batch-STARK input proof.
///
/// This contains the circuit representation of a STARK proof, with all
/// commitments, opened values, and the opening proof as targets.
#[derive(Clone)]
pub struct BatchProofTargets<
    SC: StarkGenericConfig,
    Comm: Recursive<SC::Challenge>,
    OpeningProof: Recursive<SC::Challenge>,
> {
    /// Commitments to trace, quotient chunks, and optional random polynomial
    /// Commitments to trace, quotient chunks, and optional random polynomial
    pub commitments_targets: CommitmentTargets<SC::Challenge, Comm>,
    /// Aggregated opened values across all instances, used for the shared PCS opening proof.
    pub flattened_opened_values_targets: OpenedValuesTargetsWithLookups<SC>,
    /// Opened values at evaluation points (zeta, zeta_next)
    pub(crate) opened_values_targets: BatchOpenedValuesTargets<SC>,
    /// PCS opening proof
    pub opening_proof: OpeningProof,
    /// Per-AIR LogUp terminal targets: `Some` when the AIR declares lookups, `None` otherwise.
    /// Each present terminal is a single extension-field value (the sum of that AIR's per-row
    /// rational contributions); the cross-AIR sum is checked to be zero during verification.
    pub lookup_terminals: Vec<Option<Target>>,
    /// Log₂ of the trace domain size for all instances in a batch-STARK proof
    pub degree_bits: Vec<usize>,
}

pub(crate) const LOOKUP_TERMINAL_COUNT_MISMATCH: &str =
    "lookup terminal count must equal the number of AIR instances";

pub(crate) const fn lookup_terminal_count_matches(
    n_instances: usize,
    lookup_terminals_len: usize,
) -> bool {
    lookup_terminals_len == n_instances
}

#[cfg(test)]
mod lookup_terminal_shape_tests {
    use super::lookup_terminal_count_matches;

    #[test]
    fn lookup_terminal_count_matches_air_instances() {
        assert!(lookup_terminal_count_matches(1, 1));
        assert!(lookup_terminal_count_matches(3, 3));
        assert!(!lookup_terminal_count_matches(1, 0));
        assert!(!lookup_terminal_count_matches(1, 2));
        assert!(!lookup_terminal_count_matches(3, 4));
    }
}

/// Target structure for STARK commitments.
#[derive(Clone)]
pub struct CommitmentTargets<F: Field, Comm: Recursive<F>> {
    /// Commitment to the trace polynomial
    pub trace_targets: Comm,
    /// Commitment to all permutation polynomials.
    pub permutation_targets: Option<Comm>,
    /// Commitment to the quotient polynomial chunks
    pub quotient_chunks_targets: Comm,
    /// Optional commitment to random polynomial (ZK mode)
    pub random_commit: Option<Comm>,
    /// Phantom data to bind the field type `F` without storing a value.
    pub _phantom: PhantomData<F>,
}

/// Target structure for opened polynomial values.
pub struct OpenedValuesTargets<SC: StarkGenericConfig> {
    /// Trace values at point zeta
    pub trace_local_targets: Vec<Target>,
    /// Trace values at point zeta * g (next row)
    pub trace_next_targets: Vec<Target>,
    /// Optional preprocessed values at point zeta
    pub preprocessed_local_targets: Option<Vec<Target>>,
    /// Optional preprocessed values at point zeta * g (next row)
    pub preprocessed_next_targets: Option<Vec<Target>>,
    /// Quotient chunk values at zeta
    pub quotient_chunks_targets: Vec<Vec<Target>>,
    /// Optional random polynomial values (ZK mode)
    pub random_targets: Option<Vec<Target>>,
    /// Phantom data to bind the STARK config type `SC` without storing a value.
    pub _phantom: PhantomData<SC>,
}

impl<SC> Clone for OpenedValuesTargets<SC>
where
    SC: StarkGenericConfig,
{
    fn clone(&self) -> Self {
        Self {
            trace_local_targets: self.trace_local_targets.clone(),
            trace_next_targets: self.trace_next_targets.clone(),
            preprocessed_local_targets: self.preprocessed_local_targets.clone(),
            preprocessed_next_targets: self.preprocessed_next_targets.clone(),
            quotient_chunks_targets: self.quotient_chunks_targets.clone(),
            random_targets: self.random_targets.clone(),
            _phantom: PhantomData,
        }
    }
}

/// Target structure for opened polynomial values, including lookups.
#[derive(Clone)]
pub struct OpenedValuesTargetsWithLookups<SC: StarkGenericConfig> {
    /// Targets for opened values without lookups.
    pub opened_values_no_lookups: OpenedValuesTargets<SC>,
    /// Targets for opened lookup values at point zeta.
    pub permutation_local_targets: Vec<Target>,
    /// Targets for opened lookup values at point zeta * g (next row).
    pub permutation_next_targets: Vec<Target>,
}

/// Target structure for opened values for all instances in a batch-STARK proof.
#[derive(Clone)]
pub(crate) struct BatchOpenedValuesTargets<SC: StarkGenericConfig> {
    /// Opened values for each instance, in the same order as provided to the prover.
    pub instances: Vec<OpenedValuesTargetsWithLookups<SC>>,
}

/// Structure which holds the targets and metadata for existing global preprocessed data.
pub(crate) struct GlobalPreprocessedTargets<Comm> {
    /// Global commitment targets for all preprocessed columns, over all instances.
    pub commitment: Comm,
    /// Per-instance metadata for preprocessed traces.
    pub instances: PreprocessedInstanceMetas,
    /// Mapping from preprocessed matrix index to the corresponding instance index.
    pub matrix_to_instance: Vec<usize>,
}

/// Structure which holds per-instance metadata for preprocessed traces
pub(crate) struct PreprocessedInstanceMetas {
    /// Vector of optional per-instance metadata
    pub instances: Vec<Option<PreprocessedInstanceMeta>>,
}

/// Target structure which holds the common data shared between prover and verifier.
pub struct CommonDataTargets<SC: StarkGenericConfig, Comm> {
    /// Preprocessed verifier data targets.
    pub(crate) preprocessed: Option<GlobalPreprocessedTargets<Comm>>,
    /// Lookup data
    pub lookups: Vec<Vec<Lookup<Val<SC>>>>,
}

impl<SC: StarkGenericConfig, Comm> CommonDataTargets<SC, Comm> {
    /// Return the global preprocessed commitment target, when the proof binds one.
    pub const fn preprocessed_commitment(&self) -> Option<&Comm> {
        match &self.preprocessed {
            Some(preprocessed) => Some(&preprocessed.commitment),
            None => None,
        }
    }
}

impl<SC: StarkGenericConfig, Comm> Recursive<SC::Challenge> for CommonDataTargets<SC, Comm>
where
    Comm: Recursive<
            SC::Challenge,
            Input = <SC::Pcs as Pcs<SC::Challenge, SC::Challenger>>::Commitment,
        >,
{
    type Input = CommonData<SC>;

    fn new(circuit: &mut CircuitBuilder<SC::Challenge>, input: &Self::Input) -> Self {
        let preprocessed = input
            .preprocessed
            .as_ref()
            .map(|prep| GlobalPreprocessedTargets {
                commitment: Comm::new(circuit, &prep.commitment),
                instances: PreprocessedInstanceMetas {
                    instances: prep.instances.clone(),
                },
                matrix_to_instance: prep.matrix_to_instance.clone(),
            });

        Self {
            preprocessed,
            // `CommonData::lookups` is `Vec<Lookups<Val<SC>>>`; we flatten each `Lookups` into a
            // plain `Vec<Lookup<Val<SC>>>` for in-circuit consumption.
            lookups: input.lookups.iter().map(|ls| ls.to_vec()).collect(),
        }
    }

    fn get_values(input: &Self::Input) -> Vec<SC::Challenge> {
        let mut values = vec![];
        if let Some(prep) = &input.preprocessed {
            values.extend(Comm::get_values(&prep.commitment));
        }

        // Lookups are given symbolically, so we don't need to extract concrete values here.
        values
    }
}

impl<SC: StarkGenericConfig> OpenedValuesTargetsWithLookups<SC> {
    /// Observe all opened values in the Fiat-Shamir transcript.
    ///
    /// This method absorbs all opened values into the challenger state,
    /// which is necessary before sampling PCS challenges.
    ///
    /// The opened values are extension field elements, so we use observe_ext_slice.
    ///
    /// # Parameters
    /// - `circuit`: Circuit builder
    /// - `challenger`: Running challenger state
    pub fn observe<BF, EF>(
        &self,
        circuit: &mut CircuitBuilder<EF>,
        challenger: &mut impl RecursiveChallenger<BF, EF>,
    ) where
        BF: PrimeField64,
        EF: ExtensionField<BF>,
    {
        // Observe random values if in ZK mode (extension field elements)
        if let Some(random_vals) = &self.opened_values_no_lookups.random_targets {
            challenger.observe_ext_slice(circuit, random_vals);
        }

        // Observe trace values at zeta and zeta_next (extension field elements)
        challenger.observe_ext_slice(circuit, &self.opened_values_no_lookups.trace_local_targets);
        challenger.observe_ext_slice(circuit, &self.opened_values_no_lookups.trace_next_targets);

        // Observe quotient chunk values (extension field elements)
        for chunk_values in &self.opened_values_no_lookups.quotient_chunks_targets {
            challenger.observe_ext_slice(circuit, chunk_values);
        }

        if let Some(preprocessed_local_targets) =
            &self.opened_values_no_lookups.preprocessed_local_targets
        {
            challenger.observe_ext_slice(circuit, preprocessed_local_targets);
        }
        if let Some(preprocessed_next_targets) =
            &self.opened_values_no_lookups.preprocessed_next_targets
        {
            challenger.observe_ext_slice(circuit, preprocessed_next_targets);
        }
        if !self.permutation_local_targets.is_empty() {
            challenger.observe_ext_slice(circuit, &self.permutation_local_targets);
        }
        if !self.permutation_next_targets.is_empty() {
            challenger.observe_ext_slice(circuit, &self.permutation_next_targets);
        }
    }
}

impl<
    SC: StarkGenericConfig,
    Comm: Recursive<SC::Challenge, Input = <SC::Pcs as Pcs<SC::Challenge, SC::Challenger>>::Commitment>,
    OpeningProof: Recursive<SC::Challenge, Input = <SC::Pcs as Pcs<SC::Challenge, SC::Challenger>>::Proof>,
> Recursive<SC::Challenge> for ProofTargets<SC, Comm, OpeningProof>
{
    type Input = Proof<SC>;

    /// Allocates the necessary circuit targets for storing the proof's public data.
    fn new(circuit: &mut CircuitBuilder<SC::Challenge>, input: &Self::Input) -> Self {
        let commitments_no_lookups = BatchCommitments {
            main: input.commitments.trace.clone(),
            permutation: None,
            quotient_chunks: input.commitments.quotient_chunks.clone(),
            random: input.commitments.random.clone(),
        };
        let commitments_targets = CommitmentTargets::new(circuit, &commitments_no_lookups);
        let opened_values_targets = OpenedValuesTargets::new(circuit, &input.opened_values);
        let opening_proof = OpeningProof::new(circuit, &input.opening_proof);

        Self {
            commitments_targets,
            opened_values_targets,
            opening_proof,
            degree_bits: input.degree_bits,
        }
    }

    fn get_values(input: &Self::Input) -> Vec<SC::Challenge> {
        let Proof {
            commitments,
            opened_values,
            opening_proof,
            degree_bits: _,
        } = input;

        let commitments_no_lookups = BatchCommitments {
            main: commitments.trace.clone(),
            permutation: None,
            quotient_chunks: commitments.quotient_chunks.clone(),
            random: commitments.random.clone(),
        };
        CommitmentTargets::<SC::Challenge, Comm>::get_values(&commitments_no_lookups)
            .into_iter()
            .chain(OpenedValuesTargets::<SC>::get_values(opened_values))
            .chain(OpeningProof::get_values(opening_proof))
            .collect()
    }

    fn get_private_values(input: &Self::Input) -> Vec<SC::Challenge> {
        let mut values = vec![];
        values.extend(OpenedValuesTargets::<SC>::get_private_values(
            &input.opened_values,
        ));
        values.extend(OpeningProof::get_private_values(&input.opening_proof));
        values
    }
}

impl<
    SC: StarkGenericConfig,
    Comm: Recursive<SC::Challenge, Input = <SC::Pcs as Pcs<SC::Challenge, SC::Challenger>>::Commitment>,
    OpeningProof: Recursive<SC::Challenge, Input = <SC::Pcs as Pcs<SC::Challenge, SC::Challenger>>::Proof>,
> Recursive<SC::Challenge> for BatchProofTargets<SC, Comm, OpeningProof>
{
    type Input = BatchProof<SC>;

    /// Allocates the necessary circuit targets for storing the proof's public data.
    fn new(circuit: &mut CircuitBuilder<SC::Challenge>, input: &Self::Input) -> Self {
        let commitments = CommitmentTargets::new(circuit, &input.commitments);
        let opened = BatchOpenedValuesTargets::new(circuit, &input.opened_values);
        let opening = OpeningProof::new(circuit, &input.opening_proof);
        let terminals = input
            .lookup_terminals
            .iter()
            .map(|t| {
                t.as_ref()
                    .map(|_| circuit.alloc_public_input("lookup terminal"))
            })
            .collect();
        Self::assemble(
            commitments,
            opened,
            opening,
            terminals,
            input.degree_bits.clone(),
        )
    }

    fn get_values(input: &Self::Input) -> Vec<SC::Challenge> {
        let BatchProof {
            commitments,
            opened_values: _,
            opening_proof,
            lookup_terminals,
            degree_bits: _,
        } = input;

        CommitmentTargets::<SC::Challenge, Comm>::get_values(commitments)
            .into_iter()
            .chain(OpeningProof::get_values(opening_proof))
            .chain(lookup_terminals.iter().flatten().map(|t| t.0))
            .collect()
    }

    fn get_private_values(input: &Self::Input) -> Vec<SC::Challenge> {
        let mut values = vec![];
        values.extend(BatchOpenedValuesTargets::<SC>::get_private_values(
            &input.opened_values,
        ));
        values.extend(OpeningProof::get_private_values(&input.opening_proof));
        values
    }
}

impl<F: Field, Comm> Recursive<F> for CommitmentTargets<F, Comm>
where
    Comm: Recursive<F>,
{
    type Input = BatchCommitments<Comm::Input>;

    fn new(circuit: &mut CircuitBuilder<F>, input: &Self::Input) -> Self {
        let trace_targets = Comm::new(circuit, &input.main);
        let permutation_targets = input
            .permutation
            .as_ref()
            .map(|perm| Comm::new(circuit, perm));
        let quotient_chunks_targets = Comm::new(circuit, &input.quotient_chunks);

        Self {
            trace_targets,
            permutation_targets,
            quotient_chunks_targets,
            random_commit: input.random.as_ref().map(|rand| Comm::new(circuit, rand)),
            _phantom: PhantomData,
        }
    }

    fn get_values(input: &Self::Input) -> Vec<F> {
        let BatchCommitments {
            main,
            permutation,
            quotient_chunks,
            random,
        } = input;

        let mut values = vec![];
        values.extend(Comm::get_values(main));
        if let Some(permutation) = permutation {
            values.extend(Comm::get_values(permutation));
        }
        values.extend(Comm::get_values(quotient_chunks));

        if let Some(random) = random {
            values.extend(Comm::get_values(random));
        }

        values
    }
}

impl<SC: StarkGenericConfig> Recursive<SC::Challenge> for OpenedValuesTargets<SC> {
    type Input = OpenedValues<SC::Challenge>;

    fn new(circuit: &mut CircuitBuilder<SC::Challenge>, input: &Self::Input) -> Self {
        let trace_local_len = input.trace_local.len();
        let trace_local_targets =
            circuit.alloc_private_inputs(trace_local_len, "trace local values");

        // `trace_next` is absent for AIRs whose constraints do not access the next row
        // (mirrors the native prover's `main_next_row_columns`-based gating); an empty
        // target vector reflects that suppression.
        let trace_next_len = input.trace_next.as_ref().map_or(0, |v| v.len());
        let trace_next_targets = circuit.alloc_private_inputs(trace_next_len, "trace next values");

        let preprocessed_local_targets = input
            .preprocessed_local
            .as_ref()
            .map(|prep| circuit.alloc_private_inputs(prep.len(), "local preprocessed values"));
        let preprocessed_next_targets = input
            .preprocessed_next
            .as_ref()
            .map(|prep| circuit.alloc_private_inputs(prep.len(), "local preprocessed values"));

        let quotient_chunks_len = input.quotient_chunks.len();
        let mut quotient_chunks_targets = Vec::with_capacity(quotient_chunks_len);
        for quotient_chunk in input.quotient_chunks.iter() {
            let quotient_chunks_cols_len = quotient_chunk.len();
            let quotient_col =
                circuit.alloc_private_inputs(quotient_chunks_cols_len, "quotient chunk columns");
            quotient_chunks_targets.push(quotient_col);
        }

        let random_targets = input
            .random
            .as_ref()
            .map(|random| circuit.alloc_private_inputs(random.len(), "random values (ZK mode)"));

        Self {
            trace_local_targets,
            trace_next_targets,
            preprocessed_local_targets,
            preprocessed_next_targets,
            quotient_chunks_targets,
            random_targets,
            _phantom: PhantomData,
        }
    }

    fn get_values(_input: &Self::Input) -> Vec<SC::Challenge> {
        vec![]
    }

    fn get_private_values(input: &Self::Input) -> Vec<SC::Challenge> {
        let OpenedValues {
            trace_local,
            trace_next,
            preprocessed_local,
            preprocessed_next,
            quotient_chunks,
            random,
        } = input;

        let mut values = vec![];
        values.extend(trace_local);
        if let Some(trace_next) = trace_next {
            values.extend(trace_next);
        }
        if let Some(preprocessed_local) = preprocessed_local {
            values.extend(preprocessed_local);
        }
        if let Some(preprocessed_next) = preprocessed_next {
            values.extend(preprocessed_next);
        }
        for chunk in quotient_chunks {
            values.extend(chunk);
        }
        if let Some(random) = random {
            values.extend(random);
        }

        values
    }
}

impl<SC: StarkGenericConfig> Recursive<SC::Challenge> for OpenedValuesTargetsWithLookups<SC> {
    type Input = OpenedValuesWithLookups<SC::Challenge>;

    fn new(circuit: &mut CircuitBuilder<SC::Challenge>, input: &Self::Input) -> Self {
        let opened_values_no_lookups = OpenedValuesTargets::new(circuit, &input.base_opened_values);

        let permutation_local_targets = circuit.alloc_private_inputs(
            input.permutation_local.len(),
            "permutation local opened values",
        );
        let permutation_next_targets = circuit.alloc_private_inputs(
            input.permutation_next.len(),
            "permutation next opened values",
        );

        Self {
            opened_values_no_lookups,
            permutation_local_targets,
            permutation_next_targets,
        }
    }

    fn get_values(_input: &Self::Input) -> Vec<SC::Challenge> {
        vec![]
    }

    fn get_private_values(input: &Self::Input) -> Vec<SC::Challenge> {
        let OpenedValuesWithLookups {
            base_opened_values,
            permutation_local,
            permutation_next,
        } = input;

        let mut values = vec![];
        values.extend(OpenedValuesTargets::<SC>::get_private_values(
            base_opened_values,
        ));
        values.extend(permutation_local);
        values.extend(permutation_next);
        values
    }
}

impl<SC: StarkGenericConfig> Recursive<SC::Challenge> for BatchOpenedValuesTargets<SC> {
    type Input = BatchOpenedValues<SC::Challenge>;

    fn new(circuit: &mut CircuitBuilder<SC::Challenge>, input: &Self::Input) -> Self {
        let instances = input
            .instances
            .iter()
            .map(|instance| OpenedValuesTargetsWithLookups::new(circuit, instance))
            .collect();

        Self { instances }
    }

    fn get_values(_input: &Self::Input) -> Vec<SC::Challenge> {
        vec![]
    }

    fn get_private_values(input: &Self::Input) -> Vec<SC::Challenge> {
        let mut values = vec![];
        for instance in &input.instances {
            values.extend(OpenedValuesTargetsWithLookups::<SC>::get_private_values(
                instance,
            ));
        }
        values
    }
}

impl<SC: StarkGenericConfig, Comm: Recursive<SC::Challenge>, OpeningProof: Recursive<SC::Challenge>>
    BatchProofTargets<SC, Comm, OpeningProof>
{
    fn assemble(
        commitments_targets: CommitmentTargets<SC::Challenge, Comm>,
        opened_values_targets: BatchOpenedValuesTargets<SC>,
        opening_proof: OpeningProof,
        lookup_terminals: Vec<Option<Target>>,
        degree_bits: Vec<usize>,
    ) -> Self {
        let mut flattened = OpenedValuesTargetsWithLookups {
            opened_values_no_lookups: OpenedValuesTargets {
                trace_local_targets: Vec::new(),
                trace_next_targets: Vec::new(),
                preprocessed_local_targets: None,
                preprocessed_next_targets: None,
                quotient_chunks_targets: Vec::new(),
                random_targets: None,
                _phantom: PhantomData,
            },
            permutation_local_targets: Vec::new(),
            permutation_next_targets: Vec::new(),
        };
        for instance in &opened_values_targets.instances {
            let base = &instance.opened_values_no_lookups;
            let out = &mut flattened.opened_values_no_lookups;
            out.trace_local_targets.extend(&base.trace_local_targets);
            out.trace_next_targets.extend(&base.trace_next_targets);
            if let Some(v) = &base.preprocessed_local_targets
                && !v.is_empty()
            {
                out.preprocessed_local_targets
                    .get_or_insert_with(Vec::new)
                    .extend(v);
            }
            if let Some(v) = &base.preprocessed_next_targets
                && !v.is_empty()
            {
                out.preprocessed_next_targets
                    .get_or_insert_with(Vec::new)
                    .extend(v);
            }
            out.quotient_chunks_targets
                .extend(base.quotient_chunks_targets.iter().cloned());
            if let Some(v) = &base.random_targets
                && !v.is_empty()
            {
                out.random_targets.get_or_insert_with(Vec::new).extend(v);
            }
            flattened
                .permutation_local_targets
                .extend(&instance.permutation_local_targets);
            flattened
                .permutation_next_targets
                .extend(&instance.permutation_next_targets);
        }
        Self {
            commitments_targets,
            opened_values_targets,
            flattened_opened_values_targets: flattened,
            opening_proof,
            lookup_terminals,
            degree_bits,
        }
    }
}

impl<SC, Comm, OpeningProof> BatchProofTargets<SC, Comm, OpeningProof>
where
    SC: StarkGenericConfig,
    Comm: crate::shape::StructuralRecursive<
            SC::Challenge,
            Input = <SC::Pcs as Pcs<SC::Challenge, SC::Challenger>>::Commitment,
        >,
    OpeningProof: crate::shape::StructuralRecursive<
            SC::Challenge,
            Input = <SC::Pcs as Pcs<SC::Challenge, SC::Challenger>>::Proof,
        >,
{
    /// Extract only dimensions and optional-component tags from a genuine proof.
    pub fn shape(input: &BatchProof<SC>) -> crate::shape::BatchProofShape {
        use crate::shape::{BatchProofShape, OpenedValuesShape};
        BatchProofShape {
            main: Comm::shape(&input.commitments.main),
            permutation: input.commitments.permutation.as_ref().map(Comm::shape),
            quotient: Comm::shape(&input.commitments.quotient_chunks),
            random: input.commitments.random.as_ref().map(Comm::shape),
            instances: input
                .opened_values
                .instances
                .iter()
                .map(|instance| {
                    let b = &instance.base_opened_values;
                    OpenedValuesShape {
                        trace_local: b.trace_local.len(),
                        trace_next: b.trace_next.as_ref().map(Vec::len),
                        preprocessed_local: b.preprocessed_local.as_ref().map(Vec::len),
                        preprocessed_next: b.preprocessed_next.as_ref().map(Vec::len),
                        quotient_chunks: b.quotient_chunks.iter().map(Vec::len).collect(),
                        random: b.random.as_ref().map(Vec::len),
                        permutation_local: instance.permutation_local.len(),
                        permutation_next: instance.permutation_next.len(),
                    }
                })
                .collect(),
            opening_proof: OpeningProof::shape(&input.opening_proof),
            lookup_terminals: input.lookup_terminals.iter().map(Option::is_some).collect(),
            degree_bits: input.degree_bits.clone(),
        }
    }

    /// Allocate in precisely the honest proof-consuming allocator's order.
    pub fn allocate_from_shape(
        circuit: &mut CircuitBuilder<SC::Challenge>,
        shape: &crate::shape::BatchProofShape,
    ) -> Self {
        assert_eq!(shape.instances.len(), shape.degree_bits.len());
        assert_eq!(shape.instances.len(), shape.lookup_terminals.len());
        let commitments = CommitmentTargets {
            trace_targets: Comm::allocate_from_shape(circuit, &shape.main),
            permutation_targets: shape
                .permutation
                .as_ref()
                .map(|s| Comm::allocate_from_shape(circuit, s)),
            quotient_chunks_targets: Comm::allocate_from_shape(circuit, &shape.quotient),
            random_commit: shape
                .random
                .as_ref()
                .map(|s| Comm::allocate_from_shape(circuit, s)),
            _phantom: PhantomData,
        };
        let instances = shape
            .instances
            .iter()
            .map(|s| {
                let b = OpenedValuesTargets {
                    trace_local_targets: circuit
                        .alloc_private_inputs(s.trace_local, "trace local values"),
                    trace_next_targets: circuit
                        .alloc_private_inputs(s.trace_next.unwrap_or(0), "trace next values"),
                    preprocessed_local_targets: s
                        .preprocessed_local
                        .map(|n| circuit.alloc_private_inputs(n, "local preprocessed values")),
                    preprocessed_next_targets: s
                        .preprocessed_next
                        .map(|n| circuit.alloc_private_inputs(n, "local preprocessed values")),
                    quotient_chunks_targets: s
                        .quotient_chunks
                        .iter()
                        .map(|&n| circuit.alloc_private_inputs(n, "quotient chunk columns"))
                        .collect(),
                    random_targets: s
                        .random
                        .map(|n| circuit.alloc_private_inputs(n, "random values (ZK mode)")),
                    _phantom: PhantomData,
                };
                OpenedValuesTargetsWithLookups {
                    opened_values_no_lookups: b,
                    permutation_local_targets: circuit.alloc_private_inputs(
                        s.permutation_local,
                        "permutation local opened values",
                    ),
                    permutation_next_targets: circuit
                        .alloc_private_inputs(s.permutation_next, "permutation next opened values"),
                }
            })
            .collect();
        let opening = OpeningProof::allocate_from_shape(circuit, &shape.opening_proof);
        let terminals = shape
            .lookup_terminals
            .iter()
            .map(|&present| present.then(|| circuit.alloc_public_input("lookup terminal")))
            .collect();
        Self::assemble(
            commitments,
            BatchOpenedValuesTargets { instances },
            opening,
            terminals,
            shape.degree_bits.clone(),
        )
    }
}
