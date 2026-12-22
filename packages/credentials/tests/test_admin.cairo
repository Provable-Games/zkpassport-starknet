// SPDX-License-Identifier: Apache-2.0
// Ported from ZKPassport's code (Copyright © 2026 ZKPassport, Apache-2.0) and changed for
// Starknet. See NOTICE.

//! Port of ZKPassportCredentials.admin.t.sol (13 tests, same order and names in snake_case).

use snforge_std::{EventSpyAssertionsTrait, spy_events};
use zkpassport_credentials::credentials::ZKPassportCredentials;
use zkpassport_credentials::credentials::ZKPassportCredentials::Errors;
use zkpassport_credentials::interfaces::{
    IZKPassportCredentialsDispatcherTrait, IZKPassportCredentialsSafeDispatcherTrait,
};
use crate::helpers::{
    DAY, Setup, addr, admin, assert_reverted_with, balance, create_default_policy, creator,
    default_requirements, deploy_with_mocks, domain, issue, params, prank, wallet, zero,
};
use crate::mock_policy_evaluator::{Errors as PolicyEvaluatorErrors, deploy_mock_policy_evaluator};
use crate::mock_root_verifier::IMockRootVerifierDispatcherTrait;

fn setup() -> (Setup, u256) {
    let s = deploy_with_mocks();
    let policy_id = create_default_policy(s);
    (s, policy_id)
}

#[test]
fn test_admin_can_pause_issue() {
    let (s, policy_id) = setup();
    prank(s, admin());
    s.ledger.pause();
    assert_reverted_with(s.safe.issue(policy_id, params()), Errors::PAUSED);
}

#[test]
fn test_others_cannot_pause() {
    let (s, _) = setup();
    prank(s, wallet());
    assert_reverted_with(s.safe.pause(), Errors::NOT_AUTHORIZED);
}

#[test]
fn test_only_admin_can_unpause() {
    let (s, policy_id) = setup();
    prank(s, admin());
    s.ledger.pause();
    prank(s, wallet());
    assert_reverted_with(s.safe.unpause(), Errors::NOT_AUTHORIZED);
    prank(s, admin());
    s.ledger.unpause();
    issue(s, policy_id);
    assert_eq!(balance(s, wallet(), policy_id), 1);
}

#[test]
fn test_pause_does_not_affect_balance_of_and_renounce() {
    let (s, policy_id) = setup();
    issue(s, policy_id);
    prank(s, admin());
    s.ledger.pause();
    assert_eq!(balance(s, wallet(), policy_id), 1);
    prank(s, wallet());
    s.ledger.renounce(policy_id);
    assert_eq!(balance(s, wallet(), policy_id), 0);
}

#[test]
fn test_pause_blocks_create_policy() {
    let (s, _) = setup();
    prank(s, admin());
    s.ledger.pause();
    prank(s, creator());
    assert_reverted_with(
        s.safe.create_policy(99, default_requirements(), DAY, "x", false, false, false, false),
        Errors::PAUSED,
    );
}

#[test]
fn test_transfer_admin() {
    let (s, _) = setup();
    let new_admin = addr('newAdmin');
    prank(s, admin());
    s.ledger.transfer_admin(new_admin);
    assert_eq!(s.ledger.admin(), new_admin);
    prank(s, new_admin);
    s.ledger.pause();
}

#[test]
fn test_admin_can_swap_policy_evaluator() {
    let (s, _) = setup();
    let new_evaluator = deploy_mock_policy_evaluator(s.verifier.contract_address);
    prank(s, admin());
    let mut spy = spy_events();
    s.ledger.set_policy_evaluator(new_evaluator);
    spy
        .assert_emitted(
            @array![
                (
                    s.address,
                    ZKPassportCredentials::Event::PolicyEvaluatorUpdated(
                        ZKPassportCredentials::PolicyEvaluatorUpdated {
                            old_evaluator: s.evaluator, new_evaluator,
                        },
                    ),
                ),
            ],
        );
    assert_eq!(s.ledger.policy_evaluator(), new_evaluator);
}

#[test]
fn test_others_cannot_swap_policy_evaluator() {
    let (s, _) = setup();
    prank(s, wallet());
    assert_reverted_with(s.safe.set_policy_evaluator(s.evaluator), Errors::NOT_AUTHORIZED);
}

#[test]
fn test_cannot_swap_policy_evaluator_to_zero() {
    let (s, _) = setup();
    prank(s, admin());
    assert_reverted_with(s.safe.set_policy_evaluator(zero()), Errors::ZERO_ADDRESS);
}

#[test]
fn test_admin_can_set_domain() {
    let (s, _) = setup();
    prank(s, admin());
    let mut spy = spy_events();
    s.ledger.set_domain("attest.example");
    spy
        .assert_emitted(
            @array![
                (
                    s.address,
                    ZKPassportCredentials::Event::DomainUpdated(
                        ZKPassportCredentials::DomainUpdated {
                            old_domain: domain(), new_domain: "attest.example",
                        },
                    ),
                ),
            ],
        );
    assert_eq!(s.ledger.domain(), "attest.example");
}

#[test]
fn test_others_cannot_set_domain() {
    let (s, _) = setup();
    prank(s, wallet());
    assert_reverted_with(s.safe.set_domain("attest.example"), Errors::NOT_AUTHORIZED);
}

#[test]
fn test_issue_verifies_against_the_current_domain() {
    let (s, policy_id) = setup();
    s.verifier.set_expected_scopes(domain(), s.ledger.policy_scope(policy_id));
    prank(s, admin());
    s.ledger.set_domain("attest.example");
    assert_reverted_with(s.safe.issue(policy_id, params()), PolicyEvaluatorErrors::WRONG_SCOPE);
    s.verifier.set_expected_scopes("attest.example", s.ledger.policy_scope(policy_id));
    issue(s, policy_id);
    assert_eq!(balance(s, wallet(), policy_id), 1);
}

#[test]
fn test_cannot_transfer_admin_to_zero() {
    let (s, _) = setup();
    prank(s, admin());
    assert_reverted_with(s.safe.transfer_admin(zero()), Errors::ZERO_ADDRESS);
}
