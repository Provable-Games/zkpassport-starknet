// SPDX-License-Identifier: Apache-2.0

use snforge_std::{
    ContractClassTrait, DeclareResultTrait, EventSpyAssertionsTrait, declare, spy_events,
    start_cheat_block_timestamp_global, start_cheat_caller_address, start_cheat_chain_id_global,
    stop_cheat_caller_address,
};
use zkpassport_credentials::credentials::ZKPassportCredentials;
use zkpassport_credentials::interfaces::{
    IZKPassportCredentialsDispatcherTrait, IZKPassportCredentialsSafeDispatcherTrait,
};
use zkpassport_evaluator::evaluator::PolicyEvaluator::{
    IPolicyEvaluatorAdminDispatcherTrait, IPolicyEvaluatorAdminSafeDispatcher,
    IPolicyEvaluatorAdminSafeDispatcherTrait,
};
use zkpassport_registry::interfaces::{
    IRegistryInstanceDispatcherTrait, IRootRegistryDispatcherTrait,
};
use crate::helpers::{
    ACCOUNT_0, ACCOUNT_1, DAY, NULLIFIER, ONE_YEAR, POLICY_ID, Setup, addr, admin, calldata,
    create_policy, create_policy_with, defaults, deploy, issue, our_requirements, proof_data,
    proof_data_with, proof_date, public_inputs, publish_root,
};

/// Submits as a relayer and returns the first felt of the panic, or 0 if it succeeded.
#[feature("safe_dispatcher")]
fn try_issue(s: Setup, policy_id: u256, data: Span<felt252>) -> felt252 {
    start_cheat_caller_address(s.ledger.contract_address, addr('relayer'));
    let r = s.safe.issue(policy_id, data);
    stop_cheat_caller_address(s.ledger.contract_address);
    match r {
        Result::Ok(()) => 0,
        Result::Err(e) => *e.at(0),
    }
}

// ---- The happy path ----

#[test]
fn issues_to_the_bound_wallet_for_a_year() {
    let s = crate::helpers::setup();
    let mut spy = spy_events();
    issue(s, POLICY_ID, proof_data('acct0'));

    let now = proof_date() + 60;
    let wallet = addr(ACCOUNT_0);
    assert_eq!(s.ledger.held_until(wallet, POLICY_ID), now + ONE_YEAR);
    assert_eq!(s.ledger.nullifier_wallet(POLICY_ID, NULLIFIER), wallet);
    spy
        .assert_emitted(
            @array![
                (
                    s.ledger.contract_address,
                    ZKPassportCredentials::Event::CredentialIssued(
                        ZKPassportCredentials::CredentialIssued {
                            wallet,
                            policy_id: POLICY_ID,
                            held_until: now + ONE_YEAR,
                            custom_data: "",
                        },
                    ),
                ),
            ],
        );
}

#[test]
fn custom_data_comes_from_the_proof() {
    let s = crate::helpers::setup();
    let mut spy = spy_events();
    issue(s, POLICY_ID, proof_data('acct1'));
    let wallet = addr(ACCOUNT_1);
    spy
        .assert_emitted(
            @array![
                (
                    s.ledger.contract_address,
                    ZKPassportCredentials::Event::CredentialIssued(
                        ZKPassportCredentials::CredentialIssued {
                            wallet,
                            policy_id: POLICY_ID,
                            held_until: proof_date() + 60 + ONE_YEAR,
                            custom_data: "provable.games",
                        },
                    ),
                ),
            ],
        );
}

#[test]
fn same_wallet_can_renew() {
    let s = crate::helpers::setup();
    issue(s, POLICY_ID, proof_data('acct0'));
    start_cheat_block_timestamp_global(proof_date() + 3600);
    issue(s, POLICY_ID, proof_data('acct0'));
    assert_eq!(s.ledger.held_until(addr(ACCOUNT_0), POLICY_ID), proof_date() + 3600 + ONE_YEAR);
}

// ---- One wallet per passport ----

#[test]
fn same_passport_cannot_credential_a_second_wallet() {
    let s = crate::helpers::setup();
    issue(s, POLICY_ID, proof_data('acct0'));
    assert_eq!(try_issue(s, POLICY_ID, proof_data('acct1')), 'SybilDetected');
}

#[test]
fn second_wallet_stays_refused_after_renounce() {
    let s = crate::helpers::setup();
    issue(s, POLICY_ID, proof_data('acct0'));
    start_cheat_caller_address(s.ledger.contract_address, addr(ACCOUNT_0));
    s.ledger.renounce(POLICY_ID);
    stop_cheat_caller_address(s.ledger.contract_address);
    assert_eq!(try_issue(s, POLICY_ID, proof_data('acct1')), 'SybilDetected');
}

#[test]
fn uniqueness_is_per_policy() {
    // The same policy id, created without uniqueness: one passport may credential two wallets.
    let s = deploy(defaults());
    let id = create_policy_with(s, 1, our_requirements(), false);
    assert_eq!(try_issue(s, id, proof_data('acct0')), 0);
    assert_eq!(try_issue(s, id, proof_data('acct1')), 0);
}

// ---- Binding ----

#[test]
fn wallet_must_match_the_bind() {
    let s = crate::helpers::setup();
    let data = proof_data_with(calldata('acct0'), 5, ACCOUNT_1, "");
    assert_eq!(try_issue(s, POLICY_ID, data), 'Proof not bound to wallet/chain');
}

#[test]
fn custom_data_must_match_the_bind() {
    let s = crate::helpers::setup();
    let data = proof_data_with(calldata('acct1'), 5, ACCOUNT_1, "something else");
    assert_eq!(try_issue(s, POLICY_ID, data), 'Proof not bound to wallet/chain');
}

#[test]
fn proof_for_another_chain_is_refused() {
    let s = crate::helpers::setup();
    assert_eq!(
        try_issue(s, POLICY_ID, proof_data('acct0_mainnet')), 'Proof not bound to wallet/chain'
    );
}

#[test]
fn proof_bound_to_mainnet_works_on_mainnet() {
    let s = crate::helpers::setup();
    start_cheat_chain_id_global('SN_MAIN');
    issue(s, POLICY_ID, proof_data('acct0_mainnet'));
    assert!(s.ledger.held_until(addr(ACCOUNT_0), POLICY_ID) > 0);
}

// ---- Scope ----

#[test]
fn proof_for_another_policy_is_refused() {
    let s = crate::helpers::setup();
    let other = create_policy(s, 2, our_requirements());
    assert_eq!(try_issue(s, other, proof_data('acct0')), 'Wrong scope');
}

#[test]
fn ledger_domain_must_match() {
    let mut o = defaults();
    o.domain = 'provable.games';
    let s = deploy(o);
    create_policy(s, 1, our_requirements());
    assert_eq!(try_issue(s, POLICY_ID, proof_data('acct0')), 'Wrong scope');
}

// ---- Dates and roots ----

#[test]
fn proof_one_day_old_is_accepted() {
    let s = crate::helpers::setup();
    start_cheat_block_timestamp_global(proof_date() + DAY);
    assert_eq!(try_issue(s, POLICY_ID, proof_data('acct0')), 0);
}

#[test]
fn proof_older_than_a_day_is_stale() {
    let s = crate::helpers::setup();
    start_cheat_block_timestamp_global(proof_date() + DAY + 1);
    assert_eq!(try_issue(s, POLICY_ID, proof_data('acct0')), 'Stale proof');
}

#[test]
fn proof_from_the_future_is_refused() {
    let s = crate::helpers::setup();
    start_cheat_block_timestamp_global(proof_date() - 1);
    assert_eq!(try_issue(s, POLICY_ID, proof_data('acct0')), 'Invalid proof date');
}

#[test]
fn unknown_certificate_root_is_refused() {
    let mut o = defaults();
    o.publish_roots = false;
    let s = deploy(o);
    create_policy(s, 1, our_requirements());
    assert_eq!(try_issue(s, POLICY_ID, proof_data('acct0')), 'Invalid certificate root');
}

#[test]
fn superseded_certificate_root_is_accepted_within_the_window() {
    let s = crate::helpers::setup();
    // A newer root, published after the proof's: the proof's root was retired less than a day
    // (the window) before the proof date.
    publish_root(s.cert_instance, 0xabc, proof_date() - 3000);
    assert_eq!(try_issue(s, POLICY_ID, proof_data('acct0')), 0);
}

#[test]
fn revoked_circuit_root_is_refused() {
    let s = crate::helpers::setup();
    let root = *public_inputs(calldata('acct0')).at(1);
    start_cheat_caller_address(s.circuit_instance.contract_address, admin());
    s.circuit_instance.set_revocation_status(root, true);
    stop_cheat_caller_address(s.circuit_instance.contract_address);
    assert_eq!(try_issue(s, POLICY_ID, proof_data('acct0')), 'Invalid circuit root');
}

#[test]
fn paused_root_registry_refuses_proofs() {
    let s = crate::helpers::setup();
    start_cheat_caller_address(s.root_registry.contract_address, admin());
    s.root_registry.pause();
    stop_cheat_caller_address(s.root_registry.contract_address);
    assert_eq!(try_issue(s, POLICY_ID, proof_data('acct0')), 'Invalid certificate root');
}

// ---- Requirements ----

#[test]
fn age_must_match_the_policy_minimum() {
    let s = deploy(defaults());
    let mut r = our_requirements();
    r.min_age = 21;
    let id = create_policy(s, 1, r);
    assert_eq!(try_issue(s, id, proof_data('acct0')), 'Age requirement not met');
}

#[test]
fn no_age_requirement_accepts_the_proof() {
    let s = deploy(defaults());
    let mut r = our_requirements();
    r.min_age = 0;
    let id = create_policy(s, 1, r);
    assert_eq!(try_issue(s, id, proof_data('acct0')), 0);
}

#[test]
fn chip_method_allowed_by_exact_entry() {
    let s = deploy(defaults());
    let mut r = our_requirements();
    r.allowed_verification_methods = array![100];
    let id = create_policy(s, 1, r);
    assert_eq!(try_issue(s, id, proof_data('acct0')), 0);
}

// ---- Nullifier type and OPRF key ----

#[test]
fn uniqueness_needs_the_configured_nullifier_type() {
    let mut o = defaults();
    o.unique_identifier_type = 0; // NON_SALTED
    let s = deploy(o);
    create_policy(s, 1, our_requirements());
    assert_eq!(try_issue(s, POLICY_ID, proof_data('acct0')), 'Wrong nullifier type');
}

#[test]
fn salted_nullifier_needs_the_oprf_key() {
    let s = crate::helpers::setup();
    start_cheat_caller_address(s.evaluator, admin());
    s.admin.set_oprf_pk_hash(0x1234);
    stop_cheat_caller_address(s.evaluator);
    assert_eq!(try_issue(s, POLICY_ID, proof_data('acct0')), 'Invalid OPRF key');
}

#[test]
fn mock_nullifier_type_cannot_be_configured() {
    let class = declare("PolicyEvaluator").unwrap().contract_class();
    // admin, root registry, dev mode, NON_SALTED_MOCK, OPRF key hash (low, high)
    let e = class.deploy(@array!['admin', 'registry', 1, 2, 0, 0]).unwrap_err();
    assert_eq!(*e.at(0), 'Type must be salted or not');
}

// ---- Proof data ----

#[test]
fn tampered_proof_is_refused() {
    let s = crate::helpers::setup();
    let raw = calldata('acct0');
    let mut tampered: Array<felt252> = array![];
    let mut i = 0;
    while i != raw.len() {
        // Flip a bit of the scoped nullifier's low limb (public input 8).
        tampered.append(if i == 17 {
            *raw.at(i) + 1
        } else {
            *raw.at(i)
        });
        i += 1;
    }
    let data = proof_data_with(tampered.span(), 5, ACCOUNT_0, "");
    assert_ne!(try_issue(s, POLICY_ID, data), 0);
    assert_eq!(s.ledger.held_until(addr(ACCOUNT_0), POLICY_ID), 0);
}

#[test]
fn unknown_outer_count_has_no_verifier() {
    let s = crate::helpers::setup();
    let data = proof_data_with(calldata('acct0'), 4, ACCOUNT_0, "");
    assert_eq!(try_issue(s, POLICY_ID, data), 'Verifier not found');
}

#[test]
fn trailing_proof_data_is_refused() {
    let s = crate::helpers::setup();
    let mut data: Array<felt252> = array![];
    data.append_span(proof_data('acct0'));
    data.append(7);
    assert_eq!(try_issue(s, POLICY_ID, data.span()), 'Malformed proof data');
}

// ---- Admin ----

#[test]
#[feature("safe_dispatcher")]
fn only_admin_sets_verifiers() {
    let s = crate::helpers::setup();
    let safe = IPolicyEvaluatorAdminSafeDispatcher { contract_address: s.evaluator };
    start_cheat_caller_address(s.evaluator, addr('mallory'));
    let e: Array<felt252> = safe.set_verifier(5, addr('fake')).unwrap_err();
    assert_eq!(*e.at(0), 'Caller is not admin');
    let e: Array<felt252> = safe.set_root_registry(addr('fake')).unwrap_err();
    assert_eq!(*e.at(0), 'Caller is not admin');
    let e: Array<felt252> = safe.set_oprf_pk_hash(1).unwrap_err();
    assert_eq!(*e.at(0), 'Caller is not admin');
    let e: Array<felt252> = safe.transfer_admin(addr('mallory')).unwrap_err();
    assert_eq!(*e.at(0), 'Caller is not admin');
    stop_cheat_caller_address(s.evaluator);
}

#[test]
fn admin_can_be_transferred() {
    let s = crate::helpers::setup();
    start_cheat_caller_address(s.evaluator, admin());
    s.admin.transfer_admin(addr('new admin'));
    stop_cheat_caller_address(s.evaluator);
    assert_eq!(s.admin.admin(), addr('new admin'));
}

#[test]
fn admin_reads() {
    let s = crate::helpers::setup();
    assert_eq!(s.admin.admin(), admin());
    assert_eq!(s.admin.unique_identifier_type(), 1);
    assert!(!s.admin.dev_mode());
    assert_eq!(s.admin.root_registry(), s.root_registry.contract_address);
}
