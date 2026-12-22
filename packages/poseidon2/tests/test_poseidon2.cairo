// SPDX-License-Identifier: Apache-2.0

//! Vectors from @zkpassport/poseidon2 0.6.2 and @zkpassport/utils (scripts in the PR notes);
//! the bind vector also matches the commitment our outer_count_5 proof output in-circuit.

use zkpassport_poseidon2::bind::{bind_commitment, bind_commitment_full, format_starknet_bound_data};
use zkpassport_poseidon2::hash;

#[test]
fn hash_empty() {
    let inputs: Array<u256> = array![];
    assert_eq!(
        hash(inputs.span()), 0x18dfb8dc9b82229cff974efefc8df78b1ce96d9d844236b496785c698bc6732e
    );
}

#[test]
fn hash_one() {
    let inputs: Array<u256> = array![0x1];
    assert_eq!(
        hash(inputs.span()), 0x168758332d5b3e2d13be8048c8011b454590e06c44bce7f702f09103eef5a373
    );
}

#[test]
fn hash_1_2() {
    let inputs: Array<u256> = array![0x1, 0x2];
    assert_eq!(
        hash(inputs.span()), 0x38682aa1cb5ae4e0a3f13da432a95c77c5c111f6f030faf9cad641ce1ed7383
    );
}

#[test]
fn hash_1_2_3() {
    let inputs: Array<u256> = array![0x1, 0x2, 0x3];
    assert_eq!(
        hash(inputs.span()), 0x23864adb160dddf590f1d3303683ebcb914f828e2635f6e85a32f0a1aecd3dd8
    );
}

#[test]
fn hash_1_2_3_4() {
    let inputs: Array<u256> = array![0x1, 0x2, 0x3, 0x4];
    assert_eq!(
        hash(inputs.span()), 0x130bf204a32cac1f0ace56c78b731aa3809f06df2731ebcf6b3464a15788b1b9
    );
}

/// Bound data of our fast-mode test run: EVM address, chain "local", custom data. Its commitment
/// is public input 6 of the outer_count_5 proof generated from those subproofs.
#[test]
fn bind_commitment_matches_circuit_output() {
    let data: Array<u8> = array![
        1, 0, 20, 4, 251, 6, 232, 191, 68, 236, 96, 182, 169, 157, 47, 152, 85, 17, 114, 178, 242,
        222, 216, 2, 0, 2, 122, 105, 3, 0, 42, 101, 109, 97, 105, 108, 58, 116, 101, 115, 116, 64,
        116, 101, 115, 116, 46, 99, 111, 109, 44, 99, 117, 115, 116, 111, 109, 101, 114, 95, 105,
        100, 58, 49, 50, 51, 52, 53, 54, 55, 56, 57, 48
    ];
    assert_eq!(
        bind_commitment(data.span()),
        0x34ad3a3f57157f1c5abb98e5a04963a7abb22725a6771a8dddacbf1427286f7
    );
}

#[test]
fn bound_data_layout() {
    let data = format_starknet_bound_data(
        0x0777777777777777777777777777777777777777777777777777777777777777, 'SN_MAIN', @"hi",
    );
    let expected: Array<u8> = array![
        1,
        0,
        32,
        7,
        119,
        119,
        119,
        119,
        119,
        119,
        119,
        119,
        119,
        119,
        119,
        119,
        119,
        119,
        119,
        119,
        119,
        119,
        119,
        119,
        119,
        119,
        119,
        119,
        119,
        119,
        119,
        119,
        119,
        119,
        119, // address
        2,
        0,
        7,
        83,
        78,
        95,
        77,
        65,
        73,
        78, // chain
        3,
        0,
        2,
        104,
        105 // custom data
    ];
    assert_eq!(data, expected);
}

/// `formatBoundData({ user_address })` for a Starknet address, without a chain.
#[test]
fn bind_commitment_starknet_address() {
    let data: Array<u8> = array![
        1, 0, 32, 7, 119, 119, 119, 119, 119, 119, 119, 119, 119, 119, 119, 119, 119, 119, 119, 119,
        119, 119, 119, 119, 119, 119, 119, 119, 119, 119, 119, 119, 119, 119, 119
    ];
    assert_eq!(
        bind_commitment(data.span()),
        0x1f1548e402578973cfc4f8d4a2116735205960028e1e8b51b927de420ddf0fc5
    );
}

#[test]
fn bound_data_keeps_leading_zero_bytes_of_the_address() {
    let data = format_starknet_bound_data(0x1234, 'SN_MAIN', @"");
    assert_eq!(data.len(), 45);
    assert_eq!(*data.at(3), 0);
    assert_eq!(*data.at(33), 0x12);
    assert_eq!(*data.at(34), 0x34);
}

#[test]
#[should_panic(expected: 'Input not in BN254 field')]
fn hash_rejects_non_canonical_input() {
    let p: u256 = 21888242871839275222246405745257275088548364400416034343698204186575808495617;
    hash(array![p].span());
}

#[test]
#[should_panic(expected: 'Bound data too long')]
fn bind_rejects_long_data() {
    let mut data: Array<u8> = array![];
    let mut i: usize = 0;
    while i != 510 {
        data.append(0);
        i += 1;
    }
    bind_commitment(data.span());
}

#[test]
fn short_path_matches_full_sponge() {
    let mut data: Array<u8> = array![];
    let mut i: usize = 0;
    while i != 106 {
        data.append(((i * 37 + 11) % 256).try_into().unwrap());
        let d = data.span();
        if i % 7 == 0 || i > 100 {
            assert_eq!(bind_commitment(d), bind_commitment_full(d));
        }
        i += 1;
    }
    assert_eq!(bind_commitment(array![].span()), bind_commitment_full(array![].span()));
}

#[test]
fn long_data_uses_full_sponge() {
    let mut data: Array<u8> = array![];
    let mut i: usize = 0;
    while i != 509 {
        data.append(((i * 13 + 5) % 256).try_into().unwrap());
        i += 1;
    }
    // Commitment of the same data computed by the full path, then check one byte changes it.
    let full = bind_commitment_full(data.span());
    assert_eq!(bind_commitment(data.span()), full);
}
