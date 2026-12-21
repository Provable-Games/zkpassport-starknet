// SPDX-License-Identifier: Apache-2.0
// Ported from ZKPassport's code (Copyright © 2026 ZKPassport, Apache-2.0) and changed for
// Starknet. See NOTICE.

//! Pure functions behind `ZKPassportCredentials`: policy ids, policy scopes, credential expiry.
//!
//! Kept free of storage and syscalls so they can be unit-tested and fuzzed on their own.

use core::integer::u128_byte_reverse;
use core::keccak::keccak_u256s_be_inputs;
use starknet::ContractAddress;

/// Upper bound for a policy's credential duration (10 years of 365 days, in seconds), keeping
/// `now + credential_duration` far below the u64 range `held_until` is stored in.
pub const MAX_CREDENTIAL_DURATION: u64 = 10 * 365 * 86400;

/// `uint256(keccak256(abi.encode(owner, salt)))`, as Solidity computes it: the owner address
/// and the salt are each written as one 32-byte big-endian word and hashed with Keccak-256.
/// A Starknet address is a felt252, so it fills the word the way an EVM address left-padded to
/// 32 bytes does. Off-chain code can derive the same id as `keccak256(abi.encode(bytes32(owner),
/// salt))`.
pub fn derive_policy_id(owner: ContractAddress, salt: u256) -> u256 {
    let owner_felt: felt252 = owner.into();
    let le = keccak_u256s_be_inputs(array![owner_felt.into(), salt].span());
    // The corelib returns the digest little-endian; Solidity reads it big-endian.
    u256 { low: u128_byte_reverse(le.high), high: u128_byte_reverse(le.low) }
}

/// The proof subscope for a policy: what `Strings.toHexString(policyId, 32)` returns in
/// Solidity, `"0x"` followed by 64 lowercase hex digits (zero-padded).
pub fn policy_scope(policy_id: u256) -> ByteArray {
    let mut out: ByteArray = "0x";
    append_hex_u64(ref out, (policy_id.high / 0x10000000000000000).try_into().unwrap());
    append_hex_u64(ref out, (policy_id.high % 0x10000000000000000).try_into().unwrap());
    append_hex_u64(ref out, (policy_id.low / 0x10000000000000000).try_into().unwrap());
    append_hex_u64(ref out, (policy_id.low % 0x10000000000000000).try_into().unwrap());
    out
}

/// Appends `value` as exactly 16 lowercase hex digits.
fn append_hex_u64(ref out: ByteArray, value: u64) {
    // Build the 16 ASCII bytes as one big-endian word, least significant digit first.
    let mut rest = value;
    let mut word: u128 = 0;
    let mut place: u128 = 1;
    let mut i: u32 = 0;
    while i != 16 {
        let (q, digit) = DivRem::div_rem(rest, 16);
        let ascii: u128 = if digit < 10 {
            '0' + digit.into()
        } else {
            'a' - 10 + digit.into()
        };
        word += ascii * place;
        rest = q;
        i += 1;
        if i != 16 {
            // 256^16 would overflow u128; the last digit needs no further shift.
            place *= 0x100;
        }
    }
    out.append_word(word.into(), 16);
}

/// Whether a policy may use `credential_duration`: between 1 second and
/// `MAX_CREDENTIAL_DURATION`, inclusive.
pub fn is_valid_credential_duration(credential_duration: u64) -> bool {
    credential_duration != 0 && credential_duration <= MAX_CREDENTIAL_DURATION
}

/// The expiry of a credential issued or renewed at `now`, or `None` when it would not land
/// strictly in the future.
///
/// Mirrors `uint64(block.timestamp + credentialDuration)` followed by the
/// `newHeldUntil <= block.timestamp` guard: the sum is truncated to 64 bits, so an expiry that
/// wraps past `u64::MAX` (or a zero duration) is rejected rather than stored.
pub fn compute_held_until(now: u64, credential_duration: u64) -> Option<u64> {
    let sum: u128 = now.into() + credential_duration.into();
    let truncated: u64 = (sum % 0x10000000000000000).try_into().unwrap();
    if truncated <= now {
        Option::None
    } else {
        Option::Some(truncated)
    }
}

/// Whether a credential recorded with `held_until` still counts at `now` (inclusive).
pub fn is_credential_live(held_until: u64, now: u64) -> bool {
    held_until >= now
}
