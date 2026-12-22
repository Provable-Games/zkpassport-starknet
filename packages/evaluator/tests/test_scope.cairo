// SPDX-License-Identifier: Apache-2.0

use zkpassport_evaluator::scope::scope_hash;

#[test]
fn scope_hash_empty_is_zero() {
    assert_eq!(scope_hash(@""), 0);
}

#[test]
fn scope_hash_known_values() {
    // getScopeHash("zkpassport.id"): public input 3 of zkPassport's own fixtures.
    assert_eq!(
        scope_hash(@"zkpassport.id"),
        0x008d535e2a7f4ee38a4d12aa88bcf21d2c2f6fa051d12eafba6655bf37e8c11c,
    );
    // Public inputs 3 and 4 of a proof made for domain "provable.games", scope "personhood".
    assert_eq!(
        scope_hash(@"provable.games"),
        0x005e2be6cde22fb1c216e06cdcfd7b2eaa63cfda43ef8d2b7833524c5005e8ea,
    );
    assert_eq!(
        scope_hash(@"personhood"),
        0x00f3a38b9b193437442e1f7f0ddd1e947a99f0c5155a342e8b52e421cbb2e014,
    );
}
