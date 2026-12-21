// SPDX-License-Identifier: Apache-2.0
// Ported from ZKPassport's code (Copyright © 2026 ZKPassport, Apache-2.0) and changed for
// Starknet. See NOTICE.

//! Added tests for the pure functions in `logic` and the packed storage records in `types`.
//! Not part of the Solidity suite.

use core::num::traits::Bounded;
use zkpassport_credentials::logic::{
    MAX_CREDENTIAL_DURATION, compute_held_until, derive_policy_id, is_credential_live,
    is_valid_credential_duration, policy_scope,
};
use zkpassport_credentials::types::{
    PolicyConfig, PolicyConfigStorePacking, WalletPolicyState, WalletPolicyStateStorePacking,
};
use crate::helpers::addr;

// ---------------------------------------------------------------------------------------------
// policy_scope == Strings.toHexString(policyId, 32)
// ---------------------------------------------------------------------------------------------

#[test]
fn test_policy_scope_matches_to_hex_string_32() {
    assert_eq!(
        policy_scope(0), "0x0000000000000000000000000000000000000000000000000000000000000000",
    );
    assert_eq!(
        policy_scope(1), "0x0000000000000000000000000000000000000000000000000000000000000001",
    );
    assert_eq!(
        policy_scope(0xdeadbeef),
        "0x00000000000000000000000000000000000000000000000000000000deadbeef",
    );
    assert_eq!(
        policy_scope(0x0123456789abcdeffedcba987654321000000000000000000000000000000000),
        "0x0123456789abcdeffedcba987654321000000000000000000000000000000000",
    );
    assert_eq!(
        policy_scope(Bounded::MAX),
        "0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    );
    assert_eq!(
        policy_scope(0x22d0a2026acc7134c00cf62e88373aba368d2fdbdedd98f62eb0cd5ea4cc7259),
        "0x22d0a2026acc7134c00cf62e88373aba368d2fdbdedd98f62eb0cd5ea4cc7259",
    );
    // Only the lowest bit of the high u128 set.
    assert_eq!(
        policy_scope(0x100000000000000000000000000000000),
        "0x0000000000000000000000000000000100000000000000000000000000000000",
    );
}

fn hex_value(c: u8) -> u256 {
    if c >= '0' && c <= '9' {
        (c - '0').into()
    } else {
        assert!(c >= 'a' && c <= 'f', "not a lowercase hex digit");
        (c - 'a' + 10).into()
    }
}

/// Shape and round trip: "0x", then 64 lowercase hex digits that parse back to the id.
#[test]
#[fuzzer(runs: 512)]
fn test_fuzz_policy_scope_round_trips(policy_id: u256) {
    let scope = policy_scope(policy_id);
    assert_eq!(scope.len(), 66);
    assert_eq!(scope.at(0).unwrap(), '0');
    assert_eq!(scope.at(1).unwrap(), 'x');
    let mut parsed: u256 = 0;
    for i in 2..66_usize {
        parsed = parsed * 16 + hex_value(scope.at(i).unwrap());
    }
    assert_eq!(parsed, policy_id);
}

// ---------------------------------------------------------------------------------------------
// derive_policy_id == uint256(keccak256(abi.encode(owner, salt)))
// ---------------------------------------------------------------------------------------------

/// Expected values computed off-chain with Keccak-256 over the 64-byte `abi.encode` layout.
#[test]
fn test_derive_policy_id_matches_solidity_abi_encode_keccak() {
    assert_eq!(
        derive_policy_id(addr('creator'), 1),
        0x22d0a2026acc7134c00cf62e88373aba368d2fdbdedd98f62eb0cd5ea4cc7259,
    );
    assert_eq!(
        derive_policy_id(addr('creator'), 0),
        0x3d09978546f9f94ef7128eeadbc325d7a19f477d37110292d88f228b39f3af5e,
    );
    assert_eq!(
        derive_policy_id(addr('other'), 1),
        0x961006806007b323960e7515994de304da3a1d430f06f906f61af1e45efdc648,
    );
    assert_eq!(
        derive_policy_id(addr(1), 2),
        0xe90b7bceb6e7df5418fb78d8ee546e97c83a08bbccc01a0644d599ccd2a7c2e0,
    );
}

// ---------------------------------------------------------------------------------------------
// Credential duration and expiry
// ---------------------------------------------------------------------------------------------

#[test]
fn test_max_credential_duration_is_ten_years() {
    assert_eq!(MAX_CREDENTIAL_DURATION, 315_360_000);
}

#[test]
fn test_credential_duration_bounds() {
    assert!(!is_valid_credential_duration(0));
    assert!(is_valid_credential_duration(1));
    assert!(is_valid_credential_duration(MAX_CREDENTIAL_DURATION));
    assert!(!is_valid_credential_duration(MAX_CREDENTIAL_DURATION + 1));
    assert!(!is_valid_credential_duration(Bounded::MAX));
}

#[test]
fn test_compute_held_until_boundaries() {
    assert_eq!(compute_held_until(100, 30), Option::Some(130));
    // A zero duration would not land in the future.
    assert_eq!(compute_held_until(100, 0), Option::None);
    // Exactly u64::MAX is still representable and in the future.
    assert_eq!(compute_held_until(Bounded::MAX - 1, 1), Option::Some(Bounded::MAX));
    // One past wraps (uint64 truncation in Solidity) and is rejected.
    assert_eq!(compute_held_until(Bounded::MAX, 1), Option::None);
    assert_eq!(compute_held_until(Bounded::MAX - 86400, 30 * 86400), Option::None);
}

/// Same answer as a checked add, for every duration a policy can hold and any timestamp.
#[test]
#[fuzzer(runs: 512)]
fn test_fuzz_compute_held_until_is_checked_add(now: u64, credential_duration: u64) {
    let credential_duration = 1 + credential_duration % MAX_CREDENTIAL_DURATION;
    let sum: u128 = now.into() + credential_duration.into();
    let expected = if sum > Bounded::<u64>::MAX.into() {
        Option::None
    } else {
        Option::Some(sum.try_into().unwrap())
    };
    assert_eq!(compute_held_until(now, credential_duration), expected);
}

#[test]
fn test_credential_is_live_until_held_until_inclusive() {
    assert!(is_credential_live(100, 99));
    assert!(is_credential_live(100, 100));
    assert!(!is_credential_live(100, 101));
    assert!(!is_credential_live(0, 1));
}

// ---------------------------------------------------------------------------------------------
// Packed storage records
// ---------------------------------------------------------------------------------------------

#[test]
#[fuzzer(runs: 512)]
fn test_fuzz_policy_config_packing_round_trips(
    credential_duration: u64, retired_at: u64, flags: u8,
) {
    let config = PolicyConfig {
        credential_duration,
        retired_at,
        enforce_uniqueness: flags & 1 != 0,
        owner_issuable: flags & 2 != 0,
        owner_bannable: flags & 4 != 0,
        owner_editable: flags & 8 != 0,
    };
    assert_eq!(PolicyConfigStorePacking::unpack(PolicyConfigStorePacking::pack(config)), config);
}

#[test]
fn test_policy_config_packing_extremes() {
    let config = PolicyConfig {
        credential_duration: Bounded::MAX,
        retired_at: Bounded::MAX,
        enforce_uniqueness: true,
        owner_issuable: true,
        owner_bannable: true,
        owner_editable: true,
    };
    assert_eq!(PolicyConfigStorePacking::unpack(PolicyConfigStorePacking::pack(config)), config);
    let empty = PolicyConfig {
        credential_duration: 0,
        retired_at: 0,
        enforce_uniqueness: false,
        owner_issuable: false,
        owner_bannable: false,
        owner_editable: false,
    };
    assert_eq!(PolicyConfigStorePacking::pack(empty), 0);
}

#[test]
#[fuzzer(runs: 512)]
fn test_fuzz_wallet_policy_state_packing_round_trips(held_until: u64, banned: bool) {
    let state = WalletPolicyState { held_until, banned };
    assert_eq!(
        WalletPolicyStateStorePacking::unpack(WalletPolicyStateStorePacking::pack(state)), state,
    );
}

#[test]
fn test_wallet_policy_state_default_packs_to_zero() {
    // An untouched storage slot reads as "no credential, not banned".
    assert_eq!(WalletPolicyStateStorePacking::pack(Default::default()), 0);
    assert_eq!(WalletPolicyStateStorePacking::unpack(0), Default::default());
}
