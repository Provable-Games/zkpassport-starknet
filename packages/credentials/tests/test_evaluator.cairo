// SPDX-License-Identifier: Apache-2.0
// Ported from ZKPassport's code (Copyright © 2026 ZKPassport, Apache-2.0) and changed for
// Starknet. See NOTICE.

//! Port of ZKPassportCredentials.evaluator.t.sol: 15 of its 18 tests, same order and names in
//! snake_case. Its two Solidity contracts become the two sections below.
//!
//! Skipped as PolicyEvaluatorV2-specific (constructor check, NONE nullifier type):
//! test_evaluator_rejects_zero_root_verifier, test_none_evaluator_issues_non_unique_policies,
//! test_uniqueness_policy_on_none_evaluator_cannot_issue. The ledger half of the last one (a
//! zero nullifier on a uniqueness policy reverts with MissingNullifier) is covered by
//! test_ledger_rejects_missing_nullifier_on_unique_policies and
//! test_unique_policy_rejects_zero_nullifier.

use snforge_std::{EventSpyAssertionsTrait, spy_events};
use starknet::ContractAddress;
use zkpassport_credentials::credentials::ZKPassportCredentials;
use zkpassport_credentials::credentials::ZKPassportCredentials::Errors;
use zkpassport_credentials::interfaces::{
    IZKPassportCredentialsDispatcherTrait, IZKPassportCredentialsSafeDispatcherTrait,
};
use crate::helpers::{
    DAY, Setup, addr, admin, assert_reverted, assert_reverted_with, assert_reverted_with_data,
    balance, create_default_policy, create_policy_as, creator, default_requirements,
    deploy_with_mocks, error_with, issue, params, prank, wallet, zero,
};
use crate::mock_evaluator_v1_2::{
    Errors as V1_2Errors, deploy_mock_evaluator_v1_2, v1_2_requirements,
};
use crate::mock_policy_evaluator::Errors as PolicyEvaluatorErrors;
use crate::mock_result_evaluator::{
    IMockResultEvaluatorDispatcher, IMockResultEvaluatorDispatcherTrait,
    deploy_mock_result_evaluator,
};
use crate::mock_root_verifier::{
    IMockRootVerifierDispatcher, IMockRootVerifierDispatcherTrait, deploy_mock_root_verifier,
};

// =============================================================================================
// ZKPassportCredentialsEvaluatorSwapTest
// =============================================================================================

#[derive(Drop, Copy)]
struct Swap {
    s: Setup,
    v1_2_verifier: IMockRootVerifierDispatcher,
    evaluator_v1_2: ContractAddress,
}

fn setup_swap() -> Swap {
    let s = deploy_with_mocks();
    let v1_2_verifier = deploy_mock_root_verifier();
    v1_2_verifier.set_bound_data(wallet(), "");
    let evaluator_v1_2 = deploy_mock_evaluator_v1_2(v1_2_verifier.contract_address);
    Swap { s, v1_2_verifier, evaluator_v1_2 }
}

fn swap_to_v1_2(c: Swap) {
    prank(c.s, admin());
    c.s.ledger.set_policy_evaluator(c.evaluator_v1_2);
}

fn create_v1_2_policy(c: Swap) -> u256 {
    create_policy_as(
        c.s,
        creator(),
        51,
        v1_2_requirements(18),
        30 * DAY,
        "https://p.example/v1_2",
        false,
        false,
        false,
        false,
    )
}

fn create_editable_v2_policy(c: Swap, enforce_uniqueness: bool) -> u256 {
    create_policy_as(
        c.s,
        creator(),
        55,
        default_requirements(),
        30 * DAY,
        "x",
        enforce_uniqueness,
        false,
        false,
        true,
    )
}

#[test]
fn test_create_policy_validates_under_the_current_evaluator() {
    let c = setup_swap();
    // V1_2-shaped requirements are two words; the V2 stand-in's decode rejects them.
    prank(c.s, creator());
    assert_reverted(
        c
            .s
            .safe
            .create_policy(
                51,
                v1_2_requirements(18),
                30 * DAY,
                "https://p.example/v1_2",
                false,
                false,
                false,
                false,
            ),
    );

    swap_to_v1_2(c);
    let policy_id = create_v1_2_policy(c);
    assert_eq!(c.s.ledger.get_policy(policy_id).evaluator, c.evaluator_v1_2);
}

#[test]
fn test_v1_2_schema_validation_runs_at_creation() {
    let c = setup_swap();
    swap_to_v1_2(c);
    prank(c.s, creator());
    assert_reverted_with(
        c
            .s
            .safe
            .create_policy(52, v1_2_requirements(200), 30 * DAY, "x", false, false, false, false),
        V1_2Errors::INVALID_REQUIREMENTS,
    );
}

#[test]
fn test_policies_issue_under_their_own_schema() {
    let c = setup_swap();
    let s = c.s;
    let v2_policy_id = create_policy_as(
        s, creator(), 53, default_requirements(), 30 * DAY, "x", true, false, false, false,
    );
    swap_to_v1_2(c);
    let v1_2_policy_id = create_v1_2_policy(c);

    // The V2 policy is still judged by V2 and enforces uniqueness: the nullifier is consumed.
    issue(s, v2_policy_id);
    assert_eq!(s.ledger.nullifier_wallet(v2_policy_id, s.verifier.nullifier()), wallet());

    // The V1_2 policy is judged by V1_2: age passes, and it does not enforce uniqueness, so
    // no binding.
    issue(s, v1_2_policy_id);
    assert_eq!(balance(s, wallet(), v1_2_policy_id), 1);
    assert_eq!(s.ledger.nullifier_wallet(v1_2_policy_id, s.verifier.nullifier()), zero());
}

#[test]
fn test_v1_2_requirement_failure_reverts_issue() {
    let c = setup_swap();
    swap_to_v1_2(c);
    let v1_2_policy_id = create_v1_2_policy(c);
    c.v1_2_verifier.set_age_ok(false);
    assert_reverted_with(c.s.safe.issue(v1_2_policy_id, params()), V1_2Errors::AGE_NOT_MET);
}

#[test]
fn test_policies_verify_under_their_own_root_verifier() {
    let c = setup_swap();
    let s = c.s;
    // Each evaluator pins its root verifier, so a swap also swaps verifiers for future
    // policies only: breaking V1_2's verifier kills the V1_2 policy but not the V2 one, and
    // vice versa.
    let v2_policy_id = create_default_policy(s);
    swap_to_v1_2(c);
    let v1_2_policy_id = create_v1_2_policy(c);

    c.v1_2_verifier.set_valid(false);
    issue(s, v2_policy_id);
    assert_eq!(balance(s, wallet(), v2_policy_id), 1);
    assert_reverted_with(s.safe.issue(v1_2_policy_id, params()), V1_2Errors::INVALID_PROOF);

    c.v1_2_verifier.set_valid(true);
    s.verifier.set_valid(false);
    issue(s, v1_2_policy_id);
    assert_eq!(balance(s, wallet(), v1_2_policy_id), 1);
    assert_reverted_with(
        s.safe.issue(v2_policy_id, params()), PolicyEvaluatorErrors::INVALID_PROOF,
    );
}

#[test]
fn test_migrate_evaluator_moves_policy_to_the_current_evaluator() {
    let c = setup_swap();
    let s = c.s;
    let policy_id = create_editable_v2_policy(c, false);
    swap_to_v1_2(c);

    let mut spy = spy_events();
    prank(s, creator());
    s.ledger.migrate_evaluator(policy_id, v1_2_requirements(18));
    spy
        .assert_emitted(
            @array![
                (
                    s.address,
                    ZKPassportCredentials::Event::PolicyEvaluatorMigrated(
                        ZKPassportCredentials::PolicyEvaluatorMigrated {
                            policy_id, old_evaluator: s.evaluator, new_evaluator: c.evaluator_v1_2,
                        },
                    ),
                ),
                (
                    s.address,
                    ZKPassportCredentials::Event::PolicyRequirementsChanged(
                        ZKPassportCredentials::PolicyRequirementsChanged { policy_id },
                    ),
                ),
            ],
        );

    let policy = s.ledger.get_policy(policy_id);
    assert_eq!(policy.evaluator, c.evaluator_v1_2);
    assert_eq!(policy.requirements, v1_2_requirements(18));
}

#[test]
fn test_migrated_policy_issues_under_the_new_evaluator() {
    let c = setup_swap();
    let s = c.s;
    let policy_id = create_editable_v2_policy(c, false);
    swap_to_v1_2(c);
    prank(s, creator());
    s.ledger.migrate_evaluator(policy_id, v1_2_requirements(18));

    c.v1_2_verifier.set_age_ok(false);
    assert_reverted_with(s.safe.issue(policy_id, params()), V1_2Errors::AGE_NOT_MET);

    c.v1_2_verifier.set_age_ok(true);
    s.verifier.set_valid(false);
    issue(s, policy_id);
    assert_eq!(balance(s, wallet(), policy_id), 1);
}

#[test]
fn test_migrate_evaluator_validates_under_the_current_evaluator() {
    let c = setup_swap();
    let policy_id = create_editable_v2_policy(c, false);
    swap_to_v1_2(c);

    prank(c.s, creator());
    assert_reverted_with(
        c.s.safe.migrate_evaluator(policy_id, v1_2_requirements(200)),
        V1_2Errors::INVALID_REQUIREMENTS,
    );
}

#[test]
fn test_migrate_evaluator_keeps_credentials_and_bindings() {
    let c = setup_swap();
    let s = c.s;
    let policy_id = create_editable_v2_policy(c, true);
    issue(s, policy_id);
    let bound_nullifier = s.verifier.nullifier();
    swap_to_v1_2(c);

    prank(s, creator());
    s.ledger.migrate_evaluator(policy_id, v1_2_requirements(18));

    assert_eq!(balance(s, wallet(), policy_id), 1);
    assert_eq!(s.ledger.nullifier_wallet(policy_id, bound_nullifier), wallet());
}

#[test]
fn test_migrate_evaluator_reverts_when_not_owner_editable() {
    let c = setup_swap();
    let policy_id = create_default_policy(c.s);
    swap_to_v1_2(c);

    prank(c.s, creator());
    assert_reverted_with(
        c.s.safe.migrate_evaluator(policy_id, v1_2_requirements(18)), Errors::NOT_EDITABLE,
    );
}

#[test]
fn test_only_policy_owner_can_migrate_evaluator() {
    let c = setup_swap();
    let policy_id = create_editable_v2_policy(c, false);
    swap_to_v1_2(c);

    prank(c.s, wallet());
    assert_reverted_with(
        c.s.safe.migrate_evaluator(policy_id, v1_2_requirements(18)), Errors::NOT_POLICY_OWNER,
    );
}

// =============================================================================================
// ZKPassportCredentialsResultInvariantsTest
// =============================================================================================

fn recipient() -> ContractAddress {
    addr('recipient')
}

#[derive(Drop, Copy)]
struct Results {
    s: Setup,
    result_evaluator: IMockResultEvaluatorDispatcher,
    policy_id: u256,
}

fn setup_results() -> Results {
    let s = deploy_with_mocks();
    let result_evaluator = deploy_mock_result_evaluator();
    prank(s, admin());
    s.ledger.set_policy_evaluator(result_evaluator.contract_address);
    let policy_id = create_default_policy(s);
    Results { s, result_evaluator, policy_id }
}

fn create_unique_policy(c: Results) -> u256 {
    create_policy_as(c.s, creator(), 2, array![].span(), 30 * DAY, "x", true, false, false, false)
}

#[test]
fn test_ledger_rejects_zero_wallet_results() {
    let c = setup_results();
    c.result_evaluator.set_result(zero(), 0, "");
    assert_reverted_with(c.s.safe.issue(c.policy_id, params()), Errors::ZERO_ADDRESS);
}

#[test]
fn test_ledger_rejects_missing_nullifier_on_unique_policies() {
    let c = setup_results();
    let unique_policy_id = create_unique_policy(c);
    c.result_evaluator.set_result(recipient(), 0, "");
    assert_reverted_with(c.s.safe.issue(unique_policy_id, params()), Errors::MISSING_NULLIFIER);
}

#[test]
fn test_ledger_enforces_sybil_protection_on_evaluator_results() {
    let c = setup_results();
    let s = c.s;
    let unique_policy_id = create_unique_policy(c);
    let nullifier: u256 = 0xBEEF;
    c.result_evaluator.set_result(recipient(), nullifier, "");
    issue(s, unique_policy_id);
    assert_eq!(s.ledger.nullifier_wallet(unique_policy_id, nullifier), recipient());

    // The same nullifier bound to a different wallet is rejected by the ledger,
    // whatever the evaluator returns.
    c.result_evaluator.set_result(addr('other'), nullifier, "");
    assert_reverted_with_data(
        s.safe.issue(unique_policy_id, params()), error_with(Errors::SYBIL_DETECTED, nullifier),
    );
}

#[test]
fn test_ledger_leaves_nullifiers_unbound_on_non_unique_policies() {
    let c = setup_results();
    let s = c.s;
    // Whether a nullifier is consumed is the policy's call, not the evaluator's: the same
    // nullifier credentials any number of wallets and a zero nullifier is accepted.
    let nullifier: u256 = 0xBEEF;
    c.result_evaluator.set_result(recipient(), nullifier, "");
    issue(s, c.policy_id);
    let other = addr('other');
    c.result_evaluator.set_result(other, nullifier, "");
    issue(s, c.policy_id);
    c.result_evaluator.set_result(addr('third'), 0, "");
    issue(s, c.policy_id);

    assert_eq!(s.ledger.nullifier_wallet(c.policy_id, nullifier), zero());
    assert_eq!(balance(s, recipient(), c.policy_id), 1);
    assert_eq!(balance(s, other, c.policy_id), 1);
}
