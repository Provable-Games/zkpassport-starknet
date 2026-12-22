// SPDX-License-Identifier: Apache-2.0

use zkpassport_validator::scope::scope_hash;
use crate::helpers::{calldata, public_inputs};

#[test]
fn scope_hash_matches_proof() {
    let pis = public_inputs(calldata(0));
    assert_eq!(scope_hash(@"provable.games"), *pis.at(3));
    assert_eq!(scope_hash(@"personhood"), *pis.at(4));
}

#[test]
fn scope_hash_empty_is_zero() {
    assert_eq!(scope_hash(@""), 0);
}

#[test]
fn scope_hash_known_value() {
    // getScopeHash("zkpassport.id"): public input 3 of zkPassport's own fixtures.
    assert_eq!(
        scope_hash(@"zkpassport.id"),
        0x008d535e2a7f4ee38a4d12aa88bcf21d2c2f6fa051d12eafba6655bf37e8c11c,
    );
}
