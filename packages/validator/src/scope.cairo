// SPDX-License-Identifier: Apache-2.0
// Ported from ZKPassport's code (Copyright © 2026 ZKPassport, Apache-2.0) and changed for
// Starknet. See NOTICE.

use core::sha256::compute_sha256_byte_array;

/// zkPassport's scope hash: the first 31 bytes of sha256(value) as a big-endian integer,
/// or 0 for an empty value. Same as `getScopeHash` in @zkpassport/utils and
/// `sha256(abi.encodePacked(value)) >> 8` in the EVM SubVerifier.
pub fn scope_hash(value: @ByteArray) -> u256 {
    if value.len() == 0 {
        return 0;
    }
    let [w0, w1, w2, w3, w4, w5, w6, w7] = compute_sha256_byte_array(value);
    let high: u128 = w0.into() * 0x1000000000000000000000000
        + w1.into() * 0x10000000000000000
        + w2.into() * 0x100000000
        + w3.into();
    let low: u128 = w4.into() * 0x1000000000000000000000000
        + w5.into() * 0x10000000000000000
        + w6.into() * 0x100000000
        + w7.into();
    u256 { low, high } / 256
}
