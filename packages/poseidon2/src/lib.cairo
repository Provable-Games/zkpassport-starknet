// SPDX-License-Identifier: Apache-2.0

//! Poseidon2 over the BN254 scalar field, matching Noir's `poseidon::poseidon2::Poseidon2::hash`
//! and `@zkpassport/poseidon2`'s `poseidon2HashAsync`. zkPassport's standard (non-EVM) circuits
//! commit to their parameters with this hash, so a Cairo verifier needs it to check those
//! commitments (for example the address a `bind` proof is bound to).

pub mod bind;
pub mod permutation;

/// BN254 scalar field modulus.
pub const BN254_P: u256 =
    21888242871839275222246405745257275088548364400416034343698204186575808495617;

/// Fixed-length Poseidon2 sponge hash with one output, as in Noir's `Poseidon2::hash(input, len)`
/// with `len == inputs.len()`. Rate 3, capacity 1, domain IV `len << 64`.
/// Panics if an input is not a canonical field element (>= BN254_P).
pub fn hash(inputs: Span<u256>) -> u256 {
    let iv: u256 = inputs.len().into() * 0x10000000000000000;
    let mut s0: u256 = 0;
    let mut s1: u256 = 0;
    let mut s2: u256 = 0;
    let mut s3: u256 = iv;
    let n = inputs.len();
    // Number of permutations: one per (zero-padded) block of 3, at least one.
    let blocks = if n == 0 {
        1
    } else {
        (n + 2) / 3
    };
    let mut b = 0;
    while b != blocks {
        let i = b * 3;
        s0 = s0 + element(inputs, i);
        s1 = s1 + element(inputs, i + 1);
        s2 = s2 + element(inputs, i + 2);
        let [o0, o1, o2, o3] = permute([s0, s1, s2, s3]);
        s0 = o0;
        s1 = o1;
        s2 = o2;
        s3 = o3;
        b += 1;
    }
    s0
}

/// The permutation on u256 state; inputs below 2^256, outputs reduced modulo BN254_P.
pub fn permute(state: [u256; 4]) -> [u256; 4] {
    let [a, b, c, d] = state;
    let [o0, o1, o2, o3] = permutation::permute([a.into(), b.into(), c.into(), d.into()]);
    [o0.try_into().unwrap(), o1.try_into().unwrap(), o2.try_into().unwrap(), o3.try_into().unwrap()]
}

/// `inputs[i]` checked to be a canonical field element, or 0 past the end (sponge padding).
fn element(inputs: Span<u256>, i: usize) -> u256 {
    if i >= inputs.len() {
        return 0;
    }
    let v = *inputs.at(i);
    assert(v < BN254_P, 'Input not in BN254 field');
    v
}
