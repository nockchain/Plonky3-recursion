use p3_circuit::ops::PermConfig;

/// FRI verifier parameters (subset needed for verification).
///
/// These parameters are extracted from the full `FriParameters` and contain
/// only the information needed during verification (not proving).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FriVerifierParams {
    /// Log₂ of the blowup factor (rate = 1/blowup)
    pub log_blowup: usize,
    /// Log₂ of the final polynomial length (after all folding rounds)
    pub log_final_poly_len: usize,
    /// Number of commit-phase proof-of-work bits required
    pub commit_pow_bits: usize,
    /// Number of query proof-of-work bits required
    pub query_pow_bits: usize,
    /// Minimum number of FRI query proofs required for soundness.
    ///
    /// The recursive verifier enforces `proof.query_proofs.len() >= num_queries`
    /// at circuit-construction time. A circuit built from a proof with fewer
    /// queries than this threshold is rejected with `InvalidProofShape`.
    ///
    /// Set to `0` only for test constructors that intentionally skip this check
    /// (see [`Self::unsafe_arithmetic_only_for_tests`]).
    pub num_queries: usize,
    /// Permutation configuration for MMCS verification (Poseidon1 or Poseidon2).
    /// When `Some`, recursive MMCS verification is performed.
    /// When `None`, only arithmetic verification is performed — this is
    /// **unsound** and only reachable via
    /// [`Self::unsafe_arithmetic_only_for_tests`].
    pub permutation_config: Option<PermConfig>,
}

impl FriVerifierParams {
    /// Create params with MMCS verification enabled.
    ///
    /// `num_queries` is the minimum number of FRI query proofs required for soundness.
    /// The circuit verifier enforces this bound at build time and rejects proofs
    /// that carry fewer queries than required.
    pub fn with_mmcs(
        log_blowup: usize,
        log_final_poly_len: usize,
        commit_pow_bits: usize,
        query_pow_bits: usize,
        num_queries: usize,
        permutation_config: impl Into<PermConfig>,
    ) -> Self {
        Self {
            log_blowup,
            log_final_poly_len,
            commit_pow_bits,
            query_pow_bits,
            num_queries,
            permutation_config: Some(permutation_config.into()),
        }
    }

    /// Create params **without MMCS verification** (arithmetic-only).
    ///
    /// # Safety / soundness
    ///
    /// A verifier built from these params checks the FRI arithmetic fold chain
    /// but does **not** verify Merkle/MMCS commitment openings. This is
    /// **unsound for production use**: a prover can open commitments to
    /// arbitrary values without detection.
    ///
    /// This constructor exists only for tests that exercise the arithmetic path
    /// in isolation. Production verifier builders must use [`Self::with_mmcs`],
    /// which is the only safe constructor and the only way to obtain a
    /// `permutation_config`. There is intentionally no `From<&FriParameters>`
    /// (or other implicit) conversion, so MMCS verification cannot be disabled
    /// accidentally.
    ///
    /// `num_queries` is set to `0` for this test constructor, meaning no
    /// minimum query count is enforced. Do **not** rely on this in production.
    pub const fn unsafe_arithmetic_only_for_tests(
        log_blowup: usize,
        log_final_poly_len: usize,
        commit_pow_bits: usize,
        query_pow_bits: usize,
    ) -> Self {
        Self {
            log_blowup,
            log_final_poly_len,
            commit_pow_bits,
            query_pow_bits,
            num_queries: 0,
            permutation_config: None,
        }
    }
}
