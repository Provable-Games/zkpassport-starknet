// SPDX-License-Identifier: Apache-2.0
// Ported from ZKPassport's code (Copyright © 2026 ZKPassport, Apache-2.0) and changed for
// Starknet. See NOTICE.

//! Types shared by the registry contracts. They mirror ZKPassport's EVM registry
//! (`IRegistryInstance.sol`, `RegistryInstance.sol`): every Solidity `bytes32` is a `u256` here,
//! because roots are BN254 field elements and do not fit in a felt252, and every timestamp is a
//! `u64` (Starknet block timestamps are `u64`).

/// How `is_root_valid` decides whether a root is acceptable. Same order and meaning as the EVM
/// `RootValidationMode` enum, so the numeric values (0..3) match.
#[derive(Drop, Copy, Serde, PartialEq, Debug, starknet::Store)]
pub enum RootValidationMode {
    /// Is root the latest root?
    #[default]
    LatestOnly,
    /// Is root either the latest or the previous root?
    LatestAndPrevious,
    /// Is root valid at timestamp T? i.e. valid_from <= T <= valid_to
    ValidAtTimestamp,
    /// Is root valid within the last W seconds from timestamp T?
    /// i.e. valid_from <= T and T - W <= valid_to
    ValidWithinWindow,
}

/// Everything stored about one root. `valid_to == 0` means "still the latest root".
#[derive(Drop, Copy, Serde, PartialEq, Debug, starknet::Store)]
pub struct HistoricalRoot {
    pub valid_from: u64,
    pub valid_to: u64,
    pub revoked: bool,
    pub leaves: u64,
    pub cid: u256,
    pub metadata1: u256,
    pub metadata2: u256,
    pub metadata3: u256,
}

/// One entry of `batch_update_roots`.
#[derive(Drop, Copy, Serde, PartialEq, Debug)]
pub struct RootInput {
    pub root: u256,
    pub valid_from: u64,
    pub valid_to: u64,
    pub revoked: bool,
    pub leaves: u64,
    pub cid: u256,
    pub metadata1: u256,
    pub metadata2: u256,
    pub metadata3: u256,
}

/// Registry ids used by ZKPassport (`library RegistryID` in the EVM `lib/Constants.sol`).
pub mod registry_id {
    pub const CERTIFICATE: u256 = 1;
    pub const CIRCUIT: u256 = 2;
    pub const SANCTIONS: u256 = 3;
    pub const ATTESTATION_REVOCATION: u256 = 4;
}
