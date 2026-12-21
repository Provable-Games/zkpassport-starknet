// SPDX-License-Identifier: Apache-2.0

use snforge_std::{
    EventSpyAssertionsTrait, spy_events, start_cheat_block_timestamp_global,
    start_cheat_caller_address, stop_cheat_caller_address,
};
use zkpassport_registry::interfaces::{
    IRegistryInstanceDispatcherTrait, IRootRegistryDispatcherTrait,
};
use zkpassport_validator::interfaces::{
    IPersonhoodValidatorDispatcherTrait, IPersonhoodValidatorSafeDispatcherTrait, Policy,
};
use zkpassport_validator::validator::PersonhoodValidator;
use crate::helpers::{
    ACCOUNT_0, ACCOUNT_1, CERT_WINDOW, CUSTOM_DATA, DOMAIN, REGISTRATION_TTL, SCOPE, VALIDITY, addr,
    admin, calldata, deploy_instance, proof_date, public_inputs, publish_root, register_as, setup,
    setup_with,
};

fn expect_revert(result: Result<u256, Array<felt252>>, error: felt252) {
    match result {
        Result::Ok(_) => panic!("expected revert"),
        Result::Err(data) => assert_eq!(*data.at(0), error),
    }
}

#[feature("safe_dispatcher")]
fn try_register(
    s: crate::helpers::Setup, account: felt252, proof: Span<felt252>,
) -> Result<u256, Array<felt252>> {
    start_cheat_caller_address(s.safe.contract_address, addr(account));
    let r = s.safe.register(crate::helpers::with_len(proof));
    stop_cheat_caller_address(s.safe.contract_address);
    r
}

// ---------------------------------------------------------------------------------------------
// Binding
// ---------------------------------------------------------------------------------------------

#[test]
fn bind_commitment_matches_proof_for_each_account() {
    let s = setup();
    let pis0 = public_inputs(calldata(0));
    let pis1 = public_inputs(calldata(1));
    assert_eq!(s.validator.expected_bind_commitment(addr(ACCOUNT_0)), *pis0.at(6));
    assert_eq!(s.validator.expected_bind_commitment(addr(ACCOUNT_1)), *pis1.at(6));
}

#[test]
fn register_valid_proof() {
    let s = setup();
    let pis = public_inputs(calldata(0));
    let mut spy = spy_events();
    let nullifier = register_as(s, ACCOUNT_0, calldata(0));
    assert_eq!(nullifier, *pis.at(8));
    assert!(s.validator.is_registered(addr(ACCOUNT_0)));
    assert_eq!(s.validator.nullifier_of(addr(ACCOUNT_0)), nullifier);
    assert_eq!(s.validator.account_of(nullifier), addr(ACCOUNT_0));
    assert_eq!(s.validator.registered_at(addr(ACCOUNT_0)), proof_date() + 60);
    assert_eq!(s.validator.registered_count(), 1);
    spy
        .assert_emitted(
            @array![
                (
                    s.validator.contract_address,
                    PersonhoodValidator::Event::Registered(
                        PersonhoodValidator::Registered {
                            account: addr(ACCOUNT_0),
                            nullifier,
                            proof_date: proof_date(),
                            expires_at: proof_date() + REGISTRATION_TTL,
                            verification_method: 100,
                        },
                    ),
                ),
            ],
        );
}

#[test]
#[feature("safe_dispatcher")]
fn proof_bound_to_another_account_is_rejected() {
    let s = setup();
    expect_revert(try_register(s, ACCOUNT_1, calldata(0)), 'Invalid param commitment');
    assert!(!s.validator.is_registered(addr(ACCOUNT_1)));
}

#[test]
#[feature("safe_dispatcher")]
fn same_passport_cannot_register_a_second_account() {
    let s = setup();
    let n0 = register_as(s, ACCOUNT_0, calldata(0));
    // A valid proof from the same passport, bound to the second account.
    assert_eq!(*public_inputs(calldata(1)).at(8), n0);
    expect_revert(try_register(s, ACCOUNT_1, calldata(1)), 'Already registered');
}

#[test]
#[feature("safe_dispatcher")]
fn account_cannot_register_twice() {
    let s = setup();
    register_as(s, ACCOUNT_0, calldata(0));
    expect_revert(try_register(s, ACCOUNT_0, calldata(0)), 'Account already registered');
}

#[test]
fn revoke_frees_nullifier_for_a_new_account() {
    let s = setup();
    let n0 = register_as(s, ACCOUNT_0, calldata(0));
    start_cheat_caller_address(s.validator.contract_address, admin());
    s.validator.revoke(addr(ACCOUNT_0));
    stop_cheat_caller_address(s.validator.contract_address);
    assert!(!s.validator.is_registered(addr(ACCOUNT_0)));
    assert_eq!(s.validator.registered_count(), 0);
    let n1 = register_as(s, ACCOUNT_1, calldata(1));
    assert_eq!(n1, n0);
    assert_eq!(s.validator.account_of(n0), addr(ACCOUNT_1));
}

#[test]
#[feature("safe_dispatcher")]
fn wrong_custom_data_is_rejected() {
    let s = setup_with(DOMAIN, SCOPE, 'starknet:SN_MAIN', false);
    expect_revert(try_register(s, ACCOUNT_0, calldata(0)), 'Invalid param commitment');
}

// ---------------------------------------------------------------------------------------------
// Proof, policy and service
// ---------------------------------------------------------------------------------------------

#[test]
#[should_panic]
fn tampered_proof_is_rejected() {
    let s = setup();
    let proof = calldata(0);
    let mut tampered: Array<felt252> = array![];
    let mut i = 0;
    for f in proof {
        // Flip the scoped nullifier's low limb (public input 8).
        if i == 1 + 2 * 8 {
            tampered.append(*f + 1);
        } else {
            tampered.append(*f);
        }
        i += 1;
    }
    register_as(s, ACCOUNT_0, tampered.span());
}

#[test]
#[feature("safe_dispatcher")]
fn wrong_static_commitment_is_rejected() {
    let s = setup();
    start_cheat_caller_address(s.validator.contract_address, admin());
    s.validator.set_policy(Policy { outer_count: 5, commitments: array![1234, 0].span() });
    stop_cheat_caller_address(s.validator.contract_address);
    expect_revert(try_register(s, ACCOUNT_0, calldata(0)), 'Invalid param commitment');
}

#[test]
#[feature("safe_dispatcher")]
fn bind_in_wrong_slot_is_rejected() {
    let s = setup();
    let pis = public_inputs(calldata(0));
    start_cheat_caller_address(s.validator.contract_address, admin());
    s.validator.set_policy(Policy { outer_count: 5, commitments: array![0, *pis.at(5)].span() });
    stop_cheat_caller_address(s.validator.contract_address);
    expect_revert(try_register(s, ACCOUNT_0, calldata(0)), 'Invalid param commitment');
}

#[test]
#[feature("safe_dispatcher")]
fn wrong_domain_is_rejected() {
    let s = setup_with('zkpassport.id', SCOPE, CUSTOM_DATA, false);
    expect_revert(try_register(s, ACCOUNT_0, calldata(0)), 'Invalid domain or scope');
}

#[test]
#[feature("safe_dispatcher")]
fn wrong_scope_is_rejected() {
    let s = setup_with(DOMAIN, 'other', CUSTOM_DATA, false);
    expect_revert(try_register(s, ACCOUNT_0, calldata(0)), 'Invalid domain or scope');
}

#[test]
#[feature("safe_dispatcher")]
fn salted_nullifier_required_rejects_non_salted() {
    let s = setup();
    start_cheat_caller_address(s.validator.contract_address, admin());
    s.validator.set_nullifier_type(1, 0x1234);
    stop_cheat_caller_address(s.validator.contract_address);
    expect_revert(try_register(s, ACCOUNT_0, calldata(0)), 'Nullifier type not allowed');
}

#[test]
#[feature("safe_dispatcher")]
fn no_verifier_is_rejected() {
    let s = setup();
    start_cheat_caller_address(s.validator.contract_address, admin());
    s.validator.set_verifier(5, addr(0));
    stop_cheat_caller_address(s.validator.contract_address);
    expect_revert(try_register(s, ACCOUNT_0, calldata(0)), 'Verifier not found');
}

#[test]
#[feature("safe_dispatcher")]
fn paused_rejects_registration() {
    let s = setup();
    start_cheat_caller_address(s.validator.contract_address, admin());
    s.validator.set_paused(true);
    stop_cheat_caller_address(s.validator.contract_address);
    expect_revert(try_register(s, ACCOUNT_0, calldata(0)), 'Contract is paused');
}

// ---------------------------------------------------------------------------------------------
// Dates and roots
// ---------------------------------------------------------------------------------------------

#[test]
fn register_at_last_valid_second() {
    let s = setup();
    start_cheat_block_timestamp_global(proof_date() + VALIDITY - 1);
    register_as(s, ACCOUNT_0, calldata(0));
}

#[test]
#[feature("safe_dispatcher")]
fn expired_proof_is_rejected() {
    let s = setup();
    start_cheat_block_timestamp_global(proof_date() + VALIDITY);
    expect_revert(try_register(s, ACCOUNT_0, calldata(0)), 'Proof outside validity period');
}

#[test]
#[feature("safe_dispatcher")]
fn future_dated_proof_is_rejected() {
    let s = setup();
    start_cheat_block_timestamp_global(proof_date() - 1);
    expect_revert(try_register(s, ACCOUNT_0, calldata(0)), 'Proof outside validity period');
}

#[test]
fn superseded_certificate_root_valid_within_window() {
    let s = setup();
    // A newer certificate root published after the fixture's root: the fixture's root was
    // retired less than a day (the window) before the proof date, so it still verifies.
    publish_root(s.cert_instance, 0xabc, proof_date() - 3000);
    register_as(s, ACCOUNT_0, calldata(0));
}

#[test]
#[feature("safe_dispatcher")]
fn unknown_certificate_root_is_rejected() {
    let s = setup();
    // Point the certificate registry at an instance that never held the fixture's root.
    let other = deploy_instance(CERT_WINDOW);
    publish_root(other, 0xabc, proof_date() - 7200);
    start_cheat_caller_address(s.root_registry.contract_address, admin());
    s.root_registry.update_registry(1, other.contract_address);
    stop_cheat_caller_address(s.root_registry.contract_address);
    expect_revert(try_register(s, ACCOUNT_0, calldata(0)), 'Invalid certificate root');
}

#[test]
#[feature("safe_dispatcher")]
fn revoked_circuit_root_is_rejected() {
    let s = setup();
    let pis = public_inputs(calldata(0));
    start_cheat_caller_address(s.circuit_instance.contract_address, admin());
    s.circuit_instance.set_revocation_status(*pis.at(1), true);
    stop_cheat_caller_address(s.circuit_instance.contract_address);
    expect_revert(try_register(s, ACCOUNT_0, calldata(0)), 'Invalid circuit root');
}

#[test]
#[feature("safe_dispatcher")]
fn paused_root_registry_rejects() {
    let s = setup();
    start_cheat_caller_address(s.root_registry.contract_address, admin());
    s.root_registry.pause();
    stop_cheat_caller_address(s.root_registry.contract_address);
    expect_revert(try_register(s, ACCOUNT_0, calldata(0)), 'Invalid certificate root');
}

// ---------------------------------------------------------------------------------------------
// Admin
// ---------------------------------------------------------------------------------------------

#[test]
#[should_panic(expected: 'Not authorized: admin only')]
fn set_policy_admin_only() {
    let s = setup();
    s.validator.set_policy(Policy { outer_count: 5, commitments: array![1, 0].span() });
}

#[test]
#[should_panic(expected: 'Policy needs one bind slot')]
fn set_policy_needs_a_bind_slot() {
    let s = setup();
    start_cheat_caller_address(s.validator.contract_address, admin());
    s.validator.set_policy(Policy { outer_count: 5, commitments: array![1, 2].span() });
}

#[test]
#[should_panic(expected: 'Policy needs one bind slot')]
fn set_policy_rejects_two_bind_slots() {
    let s = setup();
    start_cheat_caller_address(s.validator.contract_address, admin());
    s.validator.set_policy(Policy { outer_count: 5, commitments: array![0, 0].span() });
}

#[test]
#[should_panic(expected: 'Unexpected public input count')]
fn set_policy_length_must_match_outer_count() {
    let s = setup();
    start_cheat_caller_address(s.validator.contract_address, admin());
    s.validator.set_policy(Policy { outer_count: 6, commitments: array![1, 0].span() });
}

#[test]
fn set_policy_shrinks_and_reads_back() {
    let s = setup();
    start_cheat_caller_address(s.validator.contract_address, admin());
    s.validator.set_policy(Policy { outer_count: 4, commitments: array![0].span() });
    stop_cheat_caller_address(s.validator.contract_address);
    assert_eq!(s.validator.policy(), Policy { outer_count: 4, commitments: array![0].span() });
}

#[test]
#[should_panic(expected: 'Salted needs OPRF key hash')]
fn salted_needs_oprf_key() {
    let s = setup();
    start_cheat_caller_address(s.validator.contract_address, admin());
    s.validator.set_nullifier_type(1, 0);
}

#[test]
#[should_panic(expected: 'Type must be salted or not')]
fn mock_type_cannot_be_required() {
    let s = setup();
    start_cheat_caller_address(s.validator.contract_address, admin());
    s.validator.set_nullifier_type(2, 0);
}

#[test]
#[should_panic(expected: 'Not authorized: admin only')]
fn revoke_admin_only() {
    let s = setup();
    register_as(s, ACCOUNT_0, calldata(0));
    s.validator.revoke(addr(ACCOUNT_0));
}

#[test]
fn transfer_admin() {
    let s = setup();
    start_cheat_caller_address(s.validator.contract_address, admin());
    s.validator.transfer_admin(addr('new admin'));
    stop_cheat_caller_address(s.validator.contract_address);
    assert_eq!(s.validator.admin(), addr('new admin'));
}

#[test]
fn constructor_stores_service() {
    let s = setup();
    let pis = public_inputs(calldata(0));
    assert_eq!(s.validator.scope_hash(), *pis.at(3));
    assert_eq!(s.validator.subscope_hash(), *pis.at(4));
    assert_eq!(s.validator.bind_custom_data(), "starknet:SN_SEPOLIA");
    assert_eq!(s.validator.validity_period_secs(), VALIDITY);
    assert_eq!(s.validator.nullifier_type(), 0);
    assert!(!s.validator.dev_mode());
}

// ---------------------------------------------------------------------------------------------
// Expiry
// ---------------------------------------------------------------------------------------------

fn set_ttl(s: crate::helpers::Setup, secs: u64) {
    start_cheat_caller_address(s.validator.contract_address, admin());
    s.validator.set_registration_ttl(secs);
    stop_cheat_caller_address(s.validator.contract_address);
}

#[test]
fn registration_lasts_one_year_from_proof_date() {
    let s = setup();
    register_as(s, ACCOUNT_0, calldata(0));
    let expires = proof_date() + REGISTRATION_TTL;
    assert_eq!(s.validator.expires_at(addr(ACCOUNT_0)), expires);
    assert_eq!(s.validator.registration_ttl_secs(), 365 * 86400);
    start_cheat_block_timestamp_global(expires - 1);
    assert!(s.validator.is_registered(addr(ACCOUNT_0)));
    start_cheat_block_timestamp_global(expires);
    assert!(!s.validator.is_registered(addr(ACCOUNT_0)));
}

#[test]
fn expiry_counts_from_proof_date_not_submission() {
    let s = setup();
    // Submitted six days after the phone made the proof: still expires a TTL after the proof.
    start_cheat_block_timestamp_global(proof_date() + 6 * 86400);
    register_as(s, ACCOUNT_0, calldata(0));
    assert_eq!(s.validator.expires_at(addr(ACCOUNT_0)), proof_date() + REGISTRATION_TTL);
}

#[test]
fn same_account_renews_after_expiry() {
    let s = setup();
    // A one-hour TTL so the fixture proof (valid for 7 days) can renew in the test.
    set_ttl(s, 3600);
    let n = register_as(s, ACCOUNT_0, calldata(0));
    start_cheat_block_timestamp_global(proof_date() + 3600);
    assert!(!s.validator.is_registered(addr(ACCOUNT_0)));
    set_ttl(s, 7200);
    assert_eq!(register_as(s, ACCOUNT_0, calldata(0)), n);
    assert!(s.validator.is_registered(addr(ACCOUNT_0)));
    assert_eq!(s.validator.expires_at(addr(ACCOUNT_0)), proof_date() + 7200);
    assert_eq!(s.validator.registered_count(), 1);
}

#[test]
fn passport_moves_to_new_account_after_expiry() {
    let s = setup();
    set_ttl(s, 3600);
    let n = register_as(s, ACCOUNT_0, calldata(0));
    start_cheat_block_timestamp_global(proof_date() + 3600);
    set_ttl(s, 7200);
    assert_eq!(register_as(s, ACCOUNT_1, calldata(1)), n);
    assert_eq!(s.validator.account_of(n), addr(ACCOUNT_1));
    assert_eq!(s.validator.nullifier_of(addr(ACCOUNT_0)), 0);
    assert_eq!(s.validator.expires_at(addr(ACCOUNT_0)), 0);
    assert!(!s.validator.is_registered(addr(ACCOUNT_0)));
    assert!(s.validator.is_registered(addr(ACCOUNT_1)));
    assert_eq!(s.validator.registered_count(), 1);
}

#[test]
#[feature("safe_dispatcher")]
fn passport_cannot_move_before_expiry() {
    let s = setup();
    set_ttl(s, 3600);
    register_as(s, ACCOUNT_0, calldata(0));
    start_cheat_block_timestamp_global(proof_date() + 3599);
    expect_revert(try_register(s, ACCOUNT_1, calldata(1)), 'Already registered');
}

#[test]
#[should_panic(expected: 'Not authorized: admin only')]
fn set_registration_ttl_admin_only() {
    let s = setup();
    s.validator.set_registration_ttl(1);
}

#[test]
#[should_panic(expected: 'Validity period is zero')]
fn registration_ttl_cannot_be_zero() {
    let s = setup();
    set_ttl(s, 0);
}

#[test]
#[feature("safe_dispatcher")]
fn proof_older_than_ttl_is_rejected() {
    let s = setup();
    set_ttl(s, 3600);
    start_cheat_block_timestamp_global(proof_date() + 3600);
    expect_revert(try_register(s, ACCOUNT_0, calldata(0)), 'Proof older than registration');
}
