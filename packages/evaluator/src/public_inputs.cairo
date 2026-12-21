// SPDX-License-Identifier: Apache-2.0
// Ported from ZKPassport's code (Copyright © 2026 ZKPassport, Apache-2.0) and changed for
// Starknet. See NOTICE.

//! Layout of the public inputs of zkPassport's `outer_count_N` circuits
//! (registry-contracts `lib/Constants.sol`, `PublicInput`).

pub const CERTIFICATE_REGISTRY_ROOT: usize = 0;
pub const CIRCUIT_REGISTRY_ROOT: usize = 1;
pub const CURRENT_DATE: usize = 2;
pub const SCOPE: usize = 3;
pub const SUBSCOPE: usize = 4;
pub const PARAM_COMMITMENTS: usize = 5;
/// Trailing inputs, counted from the end.
pub const NULLIFIER_TYPE_FROM_END: usize = 4;
pub const SCOPED_NULLIFIER_FROM_END: usize = 3;
pub const OPRF_PK_HASH_FROM_END: usize = 2;
pub const VERIFICATION_METHOD_FROM_END: usize = 1;
/// outer_count_N has N - 3 param commitments, so N + 6 public inputs.
pub const FIXED_INPUTS: usize = 9;

/// `NullifierType` in registry-contracts `lib/Types.sol`.
pub mod nullifier_type {
    pub const NON_SALTED: u8 = 0;
    pub const SALTED: u8 = 1;
    pub const NON_SALTED_MOCK: u8 = 2;
    pub const SALTED_MOCK: u8 = 3;
    pub const NONE: u8 = 4;
}

/// `VerificationMethod` in registry-contracts `lib/VerificationMethods.sol`.
pub mod verification_method {
    /// The eMRTD chip, signed by the issuing country (CSCA -> DSC).
    pub const ICAO_CHIP: u256 = 100;
}
