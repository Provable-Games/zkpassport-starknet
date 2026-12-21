// SPDX-License-Identifier: Apache-2.0
// Ported from ZKPassport's code (Copyright © 2026 ZKPassport, Apache-2.0) and changed for
// Starknet. See NOTICE.

//! zkPassport `bind` parameter commitments (standard, non-EVM variant).
//!
//! Mirrors `getBindParameterCommitment` in @zkpassport/utils `circuits/bind.ts`:
//! poseidon2([ProofType.BIND, 17, ...packBeBytesIntoFields(rightPad(data, 509), 31)]).

use crate::{BN254_P, hash, permute};

/// `ProofType.BIND` in @zkpassport/utils.
pub const PROOF_TYPE_BIND: u256 = 8;
/// Maximum bound-data length in bytes.
pub const BIND_MAX_LEN: usize = 509;
/// `ProofTypeLength[BIND].standard`: number of 31-byte fields the padded data packs into.
pub const BIND_FIELDS: usize = 17;

/// Tags of `formatBoundData`.
pub const TAG_USER_ADDRESS: u8 = 1;
pub const TAG_CHAIN_ID: u8 = 2;
pub const TAG_CUSTOM_DATA: u8 = 3;

/// Bound data up to this length leaves hash inputs 2..14 zero, so the first five sponge blocks
/// absorb only constants ([8, 17, 0, ...]) and the state after them is `SHORT_MIDSTATE`.
/// (Field 12 covers bytes [106, 137).)
pub const SHORT_MAX_LEN: usize = 106;
const SHORT_MIDSTATE: [u256; 4] = [
    0x9c3337f5ebf84fc836b1a7851b85c122741ab33e92ba45d2872e46a4cd9db50,
    0xcfae0adda13d1dc37555f89945934e1d4a0fe58cff9c80b34e11de2d7b7a13b,
    0x73ee5241540a18576887ec38506b9616bf529d61c6ac55ff7ac89900995a225,
    0xefd8f1845737b380f3dc39c7614eed7b0dacf280beb6fab1c68b877e8e6c3fc,
];

/// The commitment the `bind` circuit outputs for `data` (already tag-length encoded).
pub fn bind_commitment(data: Span<u8>) -> u256 {
    assert(data.len() <= BIND_MAX_LEN, 'Bound data too long');
    let fields = pack_fields(data);
    if data.len() <= SHORT_MAX_LEN {
        let [mut s0, mut s1, mut s2, s3] = SHORT_MIDSTATE;
        // Block 6 is hash inputs 15..17 = fields 13..15, block 7 is input 18 = field 16.
        let [o0, o1, o2, o3] = permute(
            [s0 + *fields.at(13), s1 + *fields.at(14), s2 + *fields.at(15), s3],
        );
        let [r0, _, _, _] = permute([o0 + *fields.at(16), o1, o2, o3]);
        return r0;
    }
    let mut inputs: Array<u256> = array![PROOF_TYPE_BIND, BIND_FIELDS.into()];
    inputs.append_span(fields);
    hash(inputs.span())
}

/// Same as `bind_commitment` but always runs the full sponge. Kept for tests.
pub fn bind_commitment_full(data: Span<u8>) -> u256 {
    assert(data.len() <= BIND_MAX_LEN, 'Bound data too long');
    let mut inputs: Array<u256> = array![PROOF_TYPE_BIND, BIND_FIELDS.into()];
    inputs.append_span(pack_fields(data));
    hash(inputs.span())
}

/// packBeBytesIntoFields(rightPad(data, 509), 31) in hash order. The first (509 % 31 = 13)
/// bytes form the LAST field and each following 31-byte chunk forms the field before it, so
/// field k holds bytes [509 - 31 * (k + 1), 509 - 31 * k), clamped at 0 for k = 16.
fn pack_fields(data: Span<u8>) -> Span<u256> {
    let mut fields: Array<u256> = array![];
    let mut k: usize = 0;
    while k != BIND_FIELDS {
        let end = BIND_MAX_LEN - 31 * k;
        let start = if end > 31 {
            end - 31
        } else {
            0
        };
        fields.append(pack_be(data, start, end));
        k += 1;
    }
    fields.span()
}

/// Big-endian value of bytes [start, end) of `data` right-padded with zeros (end - start <= 31,
/// so the value fits a felt252 and is below BN254_P).
fn pack_be(data: Span<u8>, start: usize, end: usize) -> u256 {
    if start >= data.len() {
        return 0;
    }
    let stop = if end < data.len() {
        end
    } else {
        data.len()
    };
    let mut v: felt252 = 0;
    let mut i = start;
    while i != stop {
        v = v * 256 + (*data.at(i)).into();
        i += 1;
    }
    // Right padding: shift by the bytes past the end of the data.
    while i != end {
        v = v * 256;
        i += 1;
    }
    let out: u256 = v.into();
    assert(out < BN254_P, 'Packed field out of range');
    out
}

/// `formatBoundData({ user_address })` for a Starknet address written as 32 bytes big-endian
/// (64 hex digits, leading zeros kept), optionally followed by `custom_data` (UTF-8 bytes).
pub fn format_bound_data(user_address: felt252, custom_data: Span<u8>) -> Array<u8> {
    let mut out: Array<u8> = array![TAG_USER_ADDRESS, 0, 32];
    let addr: u256 = user_address.into();
    append_u128_be(ref out, addr.high);
    append_u128_be(ref out, addr.low);
    if custom_data.len() > 0 {
        let len = custom_data.len();
        assert(len < 0x10000, 'Custom data too long');
        out.append(TAG_CUSTOM_DATA);
        out.append((len / 256).try_into().unwrap());
        out.append((len % 256).try_into().unwrap());
        out.append_span(custom_data);
    }
    out
}

/// `formatBoundData({ user_address, chain, custom_data })` for Starknet: the address as 32 bytes
/// big-endian (tag 1), the chain id's big-endian bytes without leading zeros (tag 2, as
/// zkPassport encodes an EVM chain id: `SN_MAIN` is 7 bytes, `SN_SEPOLIA` 10), then the custom
/// data's UTF-8 bytes if any (tag 3).
pub fn format_starknet_bound_data(
    user_address: felt252, chain_id: felt252, custom_data: @ByteArray,
) -> Array<u8> {
    let mut out: Array<u8> = array![TAG_USER_ADDRESS, 0, 32];
    let addr: u256 = user_address.into();
    append_u128_be(ref out, addr.high);
    append_u128_be(ref out, addr.low);

    // Chain id: minimal big-endian bytes, collected least significant first.
    let mut chain: u256 = chain_id.into();
    assert(chain != 0, 'Chain id is zero');
    let mut le: Array<u8> = array![];
    while chain != 0 {
        let (q, r) = DivRem::div_rem(chain, 256);
        le.append(r.try_into().unwrap());
        chain = q;
    }
    let le = le.span();
    out.append(TAG_CHAIN_ID);
    out.append(0);
    out.append(le.len().try_into().unwrap());
    let mut j = le.len();
    while j != 0 {
        j -= 1;
        out.append(*le.at(j));
    }

    let len = custom_data.len();
    if len > 0 {
        assert(len < 0x10000, 'Custom data too long');
        out.append(TAG_CUSTOM_DATA);
        out.append((len / 256).try_into().unwrap());
        out.append((len % 256).try_into().unwrap());
        let mut i: usize = 0;
        while i != len {
            out.append(custom_data.at(i).unwrap());
            i += 1;
        }
    }
    out
}

/// Appends the 16 big-endian bytes of `v`.
fn append_u128_be(ref out: Array<u8>, v: u128) {
    let mut le: Array<u8> = array![];
    let mut x = v;
    let mut i: usize = 0;
    while i != 16 {
        let (q, r) = DivRem::div_rem(x, 256);
        le.append(r.try_into().unwrap());
        x = q;
        i += 1;
    }
    let le = le.span();
    let mut j: usize = 16;
    while j != 0 {
        j -= 1;
        out.append(*le.at(j));
    }
}
