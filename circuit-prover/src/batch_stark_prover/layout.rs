//! Logical proof metadata derived from compiled operations, without witness execution.
use p3_circuit::Circuit;
use p3_circuit::ops::Op;

use super::*;

/// Logical operation counts and table tags in prover registration order.
pub struct CircuitProofLayout<SC: StarkGenericConfig> {
    pub table_packing: TablePacking,
    pub rows: RowCounts,
    pub alu_variant: AirVariant,
    pub ext_degree: usize,
    pub w_binomial: Option<Val<SC>>,
    pub alu_quintic_trinomial: bool,
    pub non_primitives: Vec<NonPrimitiveTableEntry<SC>>,
}

impl<SC: StarkGenericConfig + 'static> CircuitProofLayout<SC> {
    pub fn from_circuit<EF, const D: usize>(
        circuit: &Circuit<EF>,
        packing: &TablePacking,
        plugins: &[Box<dyn TableProver<SC>>],
    ) -> Result<Self, String>
    where
        EF: Field + ExtensionField<Val<SC>> + ExtractBinomialW<Val<SC>>,
    {
        let mut rows = [0usize; NUM_PRIMITIVE_TABLES];
        let mut counts = BTreeMap::<NpoTypeId, usize>::new();
        for op in &circuit.ops {
            match op {
                Op::Const { .. } => rows[0] += 1,
                Op::Public { .. } => rows[1] += 1,
                Op::Alu { .. } => rows[2] += 1,
                Op::NonPrimitiveOpWithExecutor { executor, .. } => {
                    *counts.entry(executor.op_type().clone()).or_default() += 1;
                }
                Op::Hint { .. } => {}
            }
        }
        let public_lanes = reduce_lanes_if_dummy("Public", rows[1] <= 1, packing.public_lanes());
        let alu_lanes = reduce_lanes_if_dummy("ALU", rows[2] <= 1, packing.alu_lanes());
        let table_packing = packing
            .clone()
            .with_public_alu_lanes(public_lanes, alu_lanes);
        let mut non_primitives = Vec::with_capacity(plugins.len());
        for plugin in plugins {
            let op_type = plugin.op_type();
            let count = counts.remove(&op_type).unwrap_or(0);
            if count != 0 {
                non_primitives.push(plugin.plan_table_entry(count, &table_packing)?);
            }
        }
        if !counts.is_empty() {
            return Err(format!(
                "unregistered circuit table operations: {:?}",
                counts.keys()
            ));
        }
        Ok(Self {
            table_packing,
            rows: RowCounts::new(rows.map(|n| n.max(1))),
            alu_variant: DEFAULT_ALU_VARIANT,
            ext_degree: D,
            w_binomial: if D > 1 { EF::extract_w() } else { None },
            alu_quintic_trinomial: D == 5 && EF::alu_is_quintic_trinomial(),
            non_primitives,
        })
    }

    /// Preserve a non-default primitive AIR variant configured on the actual prover.
    pub const fn with_alu_variant(mut self, variant: AirVariant) -> Self {
        self.alu_variant = variant;
        self
    }
}

/// Borrowed, proof-value-free view shared by honest proof and setup consumers.
pub struct BatchStarkProofMetadataRef<'a, SC: StarkGenericConfig> {
    pub table_packing: &'a TablePacking,
    pub public_binding_lanes: usize,
    pub rows: RowCounts,
    pub alu_variant: AirVariant,
    pub ext_degree: usize,
    pub w_binomial: Option<Val<SC>>,
    pub alu_quintic_trinomial: bool,
    pub non_primitives: &'a [NonPrimitiveTableEntry<SC>],
    pub stark_common: &'a CommonData<SC>,
}

impl<SC: StarkGenericConfig> Copy for BatchStarkProofMetadataRef<'_, SC> {}

impl<SC: StarkGenericConfig> Clone for BatchStarkProofMetadataRef<'_, SC> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<SC: StarkGenericConfig> BatchStarkProofMetadataRef<'_, SC> {
    pub fn validate(&self) -> Result<(), ProofMetadataError> {
        match self.ext_degree {
            1 | 2 | 4 | 5 | 6 | 8 => {}
            d => return Err(ProofMetadataError::UnsupportedExtDegree(d)),
        }
        self.rows.validate()?;
        self.table_packing.validate()?;
        if self.public_binding_lanes != self.table_packing.public_binding_lanes() {
            return Err(ProofMetadataError::PublicBindingMismatch {
                proof_lanes: self.public_binding_lanes,
                packing_lanes: self.table_packing.public_binding_lanes(),
            });
        }
        validate_non_primitive_entries(self.non_primitives)?;
        validate_stark_common_metadata(self.stark_common, None)
    }
}

impl<SC: StarkGenericConfig> BatchStarkProof<SC> {
    pub fn as_metadata(&self) -> BatchStarkProofMetadataRef<'_, SC> {
        BatchStarkProofMetadataRef {
            table_packing: &self.table_packing,
            public_binding_lanes: self.public_binding_lanes,
            rows: self.rows,
            alu_variant: self.alu_variant,
            ext_degree: self.ext_degree,
            w_binomial: self.w_binomial,
            alu_quintic_trinomial: self.alu_quintic_trinomial,
            non_primitives: &self.non_primitives,
            stark_common: &self.stark_common,
        }
    }
}

macro_rules! metadata_layout {
    ($metadata:ty, $config:ty) => {
        impl $metadata {
            pub fn from_layout(
                layout: CircuitProofLayout<$config>,
                common: &CommonData<$config>,
            ) -> Result<Self, ProofMetadataError> {
                let metadata = Self {
                    public_binding_lanes: layout.table_packing.public_binding_lanes(),
                    table_packing: layout.table_packing,
                    rows: layout.rows,
                    alu_variant: layout.alu_variant,
                    ext_degree: layout.ext_degree,
                    w_binomial: layout.w_binomial,
                    alu_quintic_trinomial: layout.alu_quintic_trinomial,
                    non_primitives: layout.non_primitives,
                    stark_common: clone_common_data(common),
                };
                metadata.validate()?;
                Ok(metadata)
            }
            pub fn as_metadata(&self) -> BatchStarkProofMetadataRef<'_, $config> {
                BatchStarkProofMetadataRef {
                    table_packing: &self.table_packing,
                    public_binding_lanes: self.public_binding_lanes,
                    rows: self.rows,
                    alu_variant: self.alu_variant,
                    ext_degree: self.ext_degree,
                    w_binomial: self.w_binomial,
                    alu_quintic_trinomial: self.alu_quintic_trinomial,
                    non_primitives: &self.non_primitives,
                    stark_common: &self.stark_common,
                }
            }
        }
    };
}
metadata_layout!(GoldilocksTip5BatchStarkProofMetadata, GoldilocksTipsConfig);
metadata_layout!(
    GoldilocksBlake3BatchStarkProofMetadata,
    GoldilocksBlake3Config
);
