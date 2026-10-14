//! # `tip5-circuit-air`
//!
//! A **from-scratch** AIR for recursive proving's **5-round Tip5**
//! permutation, built from the native spec and KAT-anchored.
//!
//! * **Construction reference:** the authoritative Tip5 paper (IACR
//!   ePrint 2023/107).
//! * **Bit-for-bit soundness oracle:**
//!   `nockchain_math::tip5::permute_5round`, frozen into the bundled
//!   golden KAT fixture `tests/fixtures/tip5_5round_golden_kat.txt`;
//!   no sibling nockchain checkout is required.
//!
//! The split-and-lookup S-box is arithmetized **algebraically and
//! lookup-free**: per byte, `c = ((b+1)^3 − 1) mod 257`. The identity
//! `LOOKUP_TABLE[b] == ((b+1)^3−1) mod 257` for every byte
//! makes this exactly equivalent to the native table — so no LogUp /
//! multiset argument is needed for permutation correctness, and the
//! whole permutation is a single self-contained AIR provable with
//! plain `p3_uni_stark::{prove,verify}`. The only residual soundness
//! obligation — that the 8-byte split of each split-lane input is the
//! unique *canonical* one (paper §4.6) — is enforced by an
//! inverse-or-zero `< p` guard and adversarially tested.
//!

#![no_std]

extern crate alloc;

/// Bundled five-round native known-answer vectors shared with nockchain-math.
#[cfg(test)]
const TIP5_GOLDEN_KAT: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/tip5_5round_golden_kat.txt"
));

mod air;
mod air_circuit;
mod air_lookup;
mod generation;
mod generation_lookup;
mod perm;
mod tip5_spec;

pub use air::{Tip5PermAir, tip5_perm_air_width};
pub use air_circuit::{
    TIP5_CIRCUIT_EXTRA_MAIN_COLS, TIP5_CIRCUIT_PREP_WIDTH, TIP5_CTL_PREP_COLS, TIP5_DIGEST,
    TIP5_OUTPUT_CTL, TIP5_RATE, TIP5_WIDTH, Tip5CircuitAir, Tip5CircuitRow,
    build_tip5_circuit_main_with_mmcs_bits, build_tip5_circuit_preprocessed,
    generate_tip5_circuit_main, tip5_inputs_from_rows,
};
pub use air_lookup::{TABLE_ROWS, Tip5PermLookupAir, tip5_lookup_air_width};
pub use generation::generate_trace_rows;
pub use generation_lookup::{generate_lookup_preprocessed, generate_lookup_trace};
pub use perm::Tip5Perm;
pub use tip5_spec::{
    LOOKUP_TABLE, MDS_FIRST_ROW, NUM_ROUNDS, NUM_SPLIT_AND_LOOKUP, P_GOLDILOCKS, ROUND_CONSTANTS,
    STATE_SIZE, mds_matrix, permute, rc_precomp,
};
