//! Value-independent layouts for recursive target allocation.
use alloc::vec::Vec;

use p3_circuit::CircuitBuilder;
use p3_field::Field;
use serde::{Deserialize, Serialize};

use crate::traits::Recursive;

/// Structural components of a PCS proof; contains no proof values.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecursiveShape {
    Cap(usize),
    HashPath(usize),
    Witness,
    Sequence(Vec<Self>),
    BatchOpening {
        widths: Vec<usize>,
        path: alloc::boxed::Box<Self>,
    },
    Fold {
        log_arity: usize,
        siblings: usize,
        path: alloc::boxed::Box<Self>,
    },
    Query {
        input: alloc::boxed::Box<Self>,
        folds: Vec<Self>,
    },
    Fri {
        caps: Vec<Self>,
        commit_pow: Vec<Self>,
        queries: Vec<Self>,
        final_poly: usize,
        query_pow: alloc::boxed::Box<Self>,
    },
}

/// Allocation from layout, with extraction from genuine inputs as the inverse boundary.
pub trait StructuralRecursive<F: Field>: Recursive<F> {
    fn shape(input: &Self::Input) -> RecursiveShape;
    fn allocate_from_shape(circuit: &mut CircuitBuilder<F>, shape: &RecursiveShape) -> Self;
}

/// Dimensions and optional-opening tags for one ordered AIR instance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenedValuesShape {
    pub trace_local: usize,
    pub trace_next: Option<usize>,
    pub preprocessed_local: Option<usize>,
    pub preprocessed_next: Option<usize>,
    pub quotient_chunks: Vec<usize>,
    pub random: Option<usize>,
    pub permutation_local: usize,
    pub permutation_next: usize,
}

/// Canonical batch allocation layout. Degree bits include the PCS ZK extension.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchProofShape {
    pub main: RecursiveShape,
    pub permutation: Option<RecursiveShape>,
    pub quotient: RecursiveShape,
    pub random: Option<RecursiveShape>,
    pub instances: Vec<OpenedValuesShape>,
    pub opening_proof: RecursiveShape,
    pub lookup_terminals: Vec<bool>,
    pub degree_bits: Vec<usize>,
}

use alloc::boxed::Box;
use alloc::{format, vec};

use p3_air::symbolic::AirLayout;
use p3_air::{Air, BaseAir};
use p3_batch_stark::{CommonData, StarkGenericConfig, Val};
use p3_commit::Pcs;
use p3_field::{Algebra, BasedVectorSpace, PackedValue};
use p3_fri::{FriParameters, compute_log_arity_for_round};
use p3_lookup::logup::LogUpGadget;
use p3_lookup::symbolic::InteractionSymbolicBuilder;
use p3_matrix::Dimensions;
use p3_merkle_tree::MerkleTreeMmcs;
use p3_uni_stark::{SymbolicExpression, SymbolicExpressionExt};

use crate::verifier::VerificationError;

/// Native MMCS geometry used by key generation, without constructing a commitment.
pub trait StructuralMmcs {
    fn layout(
        &self,
        dimensions: &[Dimensions],
    ) -> Result<(RecursiveShape, RecursiveShape), VerificationError>;
}

impl<P: PackedValue, PW: PackedValue, H, C, const N: usize, const D: usize> StructuralMmcs
    for MerkleTreeMmcs<P, PW, H, C, N, D>
{
    fn layout(
        &self,
        dimensions: &[Dimensions],
    ) -> Result<(RecursiveShape, RecursiveShape), VerificationError> {
        let schedule = self
            .proof_arity_schedule(dimensions)
            .map_err(|e| VerificationError::InvalidProofShape(format!("{e:?}")))?;
        let pad = |h: usize| if h <= 1 { h } else { h.div_ceil(N) * N };
        let mut cap_roots = pad(dimensions.iter().map(|d| d.height).max().unwrap_or(0));
        for &arity in &schedule {
            cap_roots = pad(cap_roots / arity);
        }
        Ok((
            RecursiveShape::Cap(cap_roots),
            RecursiveShape::HashPath(schedule.iter().map(|a| a - 1).sum()),
        ))
    }
}

/// Plan the non-hiding two-adic FRI proof emitted by the pinned batch prover.
/// `degree_bits` are extended trace degree bits, exactly as passed to `ProverData`.
pub fn plan_batch_proof_shape<SC, A, IM, FM, FMS>(
    config: &SC,
    airs: &[A],
    common: &CommonData<SC>,
    degree_bits: &[usize],
    fri: &FriParameters<FM>,
    input_mmcs: &IM,
    fri_mmcs: &FMS,
) -> Result<BatchProofShape, VerificationError>
where
    SC: StarkGenericConfig,
    A: BaseAir<Val<SC>> + Air<InteractionSymbolicBuilder<Val<SC>, SC::Challenge>>,
    SymbolicExpressionExt<Val<SC>, SC::Challenge>:
        Algebra<SymbolicExpression<Val<SC>>> + Algebra<SC::Challenge>,
    IM: StructuralMmcs,
    FMS: StructuralMmcs,
{
    let invalid = |message: &str| VerificationError::InvalidProofShape(message.into());
    if SC::Pcs::ZK {
        return Err(invalid("non-hiding FRI planner requires a non-hiding PCS"));
    }
    if airs.is_empty() || airs.len() != degree_bits.len() || airs.len() != common.lookups.len() {
        return Err(invalid("AIR, degree and lookup counts must match"));
    }
    if let Some(prep) = &common.preprocessed
        && (prep.instances.len() != airs.len()
            || prep.matrix_to_instance.iter().any(|&i| i >= airs.len()))
    {
        return Err(invalid("invalid preprocessing instance layout"));
    }
    let mut instances = Vec::with_capacity(airs.len());
    let mut main_dims = Vec::with_capacity(airs.len());
    let mut quotient_dims = Vec::new();
    let mut permutation_dims = Vec::new();
    for (i, air) in airs.iter().enumerate() {
        let pre_w = common
            .preprocessed
            .as_ref()
            .and_then(|p| p.instances[i].as_ref())
            .map_or(0, |m| m.width);
        let layout = AirLayout {
            preprocessed_width: pre_w,
            main_width: air.width(),
            num_public_values: air.num_public_values(),
            num_periodic_columns: air.num_periodic_columns(),
            ..Default::default()
        };
        let log_q = p3_batch_stark::symbolic::get_log_num_quotient_chunks::<
            Val<SC>,
            SC::Challenge,
            A,
            LogUpGadget,
        >(
            air,
            layout,
            &common.lookups[i],
            config.is_zk(),
            &LogUpGadget::new(),
        );
        let chunks = 1usize << (log_q + config.is_zk());
        let height = 1usize << (degree_bits[i] + fri.log_blowup);
        main_dims.push(Dimensions {
            width: air.width(),
            height,
        });
        // get_quotient_ldes uses the extended trace degree for every chunk.
        quotient_dims.extend((0..chunks).map(|_| Dimensions {
            width: SC::Challenge::DIMENSION,
            height,
        }));
        let lookup_width = if common.lookups[i].is_empty() {
            0
        } else {
            common.lookups[i].len() + 1
        };
        if lookup_width != 0 {
            permutation_dims.push(Dimensions {
                width: lookup_width * SC::Challenge::DIMENSION,
                height,
            });
        }
        instances.push(OpenedValuesShape {
            trace_local: air.width(),
            trace_next: (!air.main_next_row_columns().is_empty()).then_some(air.width()),
            preprocessed_local: (pre_w != 0).then_some(pre_w),
            preprocessed_next: (pre_w != 0 && !air.preprocessed_next_row_columns().is_empty())
                .then_some(pre_w),
            quotient_chunks: vec![SC::Challenge::DIMENSION; chunks],
            random: None,
            permutation_local: lookup_width * SC::Challenge::DIMENSION,
            permutation_next: lookup_width * SC::Challenge::DIMENSION,
        });
    }
    let (main, main_path) = input_mmcs.layout(&main_dims)?;
    let (quotient, quotient_path) = input_mmcs.layout(&quotient_dims)?;
    let mut rounds = vec![
        RecursiveShape::BatchOpening {
            widths: main_dims.iter().map(|d| d.width).collect(),
            path: Box::new(main_path),
        },
        RecursiveShape::BatchOpening {
            widths: quotient_dims.iter().map(|d| d.width).collect(),
            path: Box::new(quotient_path),
        },
    ];
    let mut all_dims = main_dims;
    all_dims.extend(quotient_dims);
    if let Some(prep) = &common.preprocessed {
        let dims: Vec<_> = prep
            .matrix_to_instance
            .iter()
            .map(|&i| {
                let m = prep.instances[i]
                    .as_ref()
                    .expect("preprocessing matrix must have instance metadata");
                Dimensions {
                    width: m.width,
                    height: 1 << (m.degree_bits + fri.log_blowup),
                }
            })
            .collect();
        let (_, path) = input_mmcs.layout(&dims)?;
        rounds.push(RecursiveShape::BatchOpening {
            widths: dims.iter().map(|d| d.width).collect(),
            path: Box::new(path),
        });
        all_dims.extend(dims);
    }
    let permutation = if permutation_dims.is_empty() {
        None
    } else {
        let (cap, path) = input_mmcs.layout(&permutation_dims)?;
        rounds.push(RecursiveShape::BatchOpening {
            widths: permutation_dims.iter().map(|d| d.width).collect(),
            path: Box::new(path),
        });
        all_dims.extend(permutation_dims);
        Some(cap)
    };
    let mut heights: Vec<_> = all_dims.iter().map(|d| d.height.ilog2() as usize).collect();
    heights.sort_unstable_by(|a, b| b.cmp(a));
    heights.dedup();
    let mut current = heights[0];
    let final_height = fri.log_blowup + fri.log_final_poly_len;
    let mut caps = Vec::new();
    let mut folds = Vec::new();
    while current > final_height {
        let next = heights.iter().copied().find(|&h| h < current);
        let log_arity = compute_log_arity_for_round(current, next, final_height, fri.max_log_arity);
        current -= log_arity;
        let (cap, path) = fri_mmcs.layout(&[Dimensions {
            width: 1 << log_arity,
            height: 1 << current,
        }])?;
        caps.push(cap);
        folds.push(RecursiveShape::Fold {
            log_arity,
            siblings: (1 << log_arity) - 1,
            path: Box::new(path),
        });
    }
    let query = RecursiveShape::Query {
        input: Box::new(RecursiveShape::Sequence(rounds)),
        folds,
    };
    let opening_proof = RecursiveShape::Fri {
        commit_pow: vec![RecursiveShape::Witness; caps.len()],
        caps,
        queries: vec![query; fri.num_queries],
        final_poly: fri.final_poly_len(),
        query_pow: Box::new(RecursiveShape::Witness),
    };
    Ok(BatchProofShape {
        main,
        permutation,
        quotient,
        random: None,
        lookup_terminals: instances.iter().map(|s| s.permutation_local != 0).collect(),
        instances,
        opening_proof,
        degree_bits: degree_bits.to_vec(),
    })
}
