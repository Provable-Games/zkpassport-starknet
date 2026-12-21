// SPDX-License-Identifier: Apache-2.0
// Ported from ZKPassport's code (Copyright © 2026 ZKPassport, Apache-2.0) and changed for
// Starknet. See NOTICE.

//! Port of ZKPassportCredentials.predicates.t.sol: the 8 of its 20 tests that check the
//! ledger's nullifier binding (same names in snake_case, same setUp policy).
//!
//! Skipped as PolicyEvaluatorV2 predicates: test_strict_policy_issues_when_all_predicates_pass,
//! test_issue_reverts_when_age_too_low, test_issue_reverts_on_excluded_nationality,
//! test_full_policy_passes_each_requirement_to_the_helper,
//! test_full_policy_rejects_each_unmet_requirement, test_nationality_inclusion_predicate,
//! test_sanctions_mode_controls_strictness, test_non_unique_policy_skips_nullifier_type_and_dedup
//! (its ledger half, no binding on non-unique policies, is
//! test_ledger_leaves_nullifiers_unbound_on_non_unique_policies), test_face_match_predicate,
//! test_regular_face_match_predicate, test_issue_reverts_when_sanctions_root_invalid,
//! test_lax_policy_skips_predicate_calls.

use zkpassport_credentials::credentials::ZKPassportCredentials::Errors;
use zkpassport_credentials::interfaces::{
    IZKPassportCredentialsDispatcherTrait, IZKPassportCredentialsSafeDispatcherTrait,
};
use crate::helpers::{
    DAY, Setup, addr, assert_reverted_with, assert_reverted_with_data, balance, create_policy_as,
    creator, default_requirements, deploy_with_mocks, error_with, issue, now, params, prank,
    requirements, wallet, warp,
};
use crate::mock_policy_evaluator::SANCTIONS_STRICT;
use crate::mock_root_verifier::IMockRootVerifierDispatcherTrait;

/// `setUp()`: a strict, uniqueness-enforcing 7-day policy (min age 18, sanctions STRICT,
/// excluding IRN and PRK).
fn setup() -> (Setup, u256) {
    let s = deploy_with_mocks();
    let strict_policy_id = create_policy_as(
        s,
        creator(),
        7,
        requirements(18, SANCTIONS_STRICT, array!['IRN', 'PRK']),
        7 * DAY,
        "https://policy.example/kyc",
        true,
        false,
        false,
        false,
    );
    (s, strict_policy_id)
}

#[test]
fn test_unique_policy_binds_nullifier_to_wallet() {
    let (s, strict_policy_id) = setup();
    issue(s, strict_policy_id);
    assert_eq!(s.ledger.nullifier_wallet(strict_policy_id, s.verifier.nullifier()), wallet());
}

#[test]
fn test_same_passport_other_wallet_is_sybil() {
    let (s, strict_policy_id) = setup();
    issue(s, strict_policy_id);
    s.verifier.set_bound_data(addr('mallory'), "");
    assert_reverted_with_data(
        s.safe.issue(strict_policy_id, params()),
        error_with(Errors::SYBIL_DETECTED, s.verifier.nullifier()),
    );
}

#[test]
fn test_same_passport_same_wallet_can_renew() {
    let (s, strict_policy_id) = setup();
    issue(s, strict_policy_id);
    issue(s, strict_policy_id);
    assert_eq!(balance(s, wallet(), strict_policy_id), 1);
}

#[test]
fn test_unique_policy_rejects_zero_nullifier() {
    let (s, strict_policy_id) = setup();
    s.verifier.set_nullifier(0);
    assert_reverted_with(s.safe.issue(strict_policy_id, params()), Errors::MISSING_NULLIFIER);
}

#[test]
fn test_nullifiers_are_scoped_per_policy() {
    let (s, strict_policy_id) = setup();
    issue(s, strict_policy_id);
    let second_unique = create_policy_as(
        s,
        creator(),
        8,
        default_requirements(),
        7 * DAY,
        "https://policy.example/2",
        true,
        false,
        false,
        false,
    );
    let other = addr('other');
    s.verifier.set_bound_data(other, "");
    issue(s, second_unique);
    assert_eq!(balance(s, other, second_unique), 1);
}

#[test]
fn test_renounce_keeps_nullifier_bound_to_original_wallet() {
    let (s, strict_policy_id) = setup();
    issue(s, strict_policy_id);
    prank(s, wallet());
    s.ledger.renounce(strict_policy_id);
    assert_eq!(s.ledger.nullifier_wallet(strict_policy_id, s.verifier.nullifier()), wallet());
    s.verifier.set_bound_data(addr('recovered'), "");
    assert_reverted_with_data(
        s.safe.issue(strict_policy_id, params()),
        error_with(Errors::SYBIL_DETECTED, s.verifier.nullifier()),
    );
}

#[test]
fn test_expired_credential_keeps_nullifier_bound_to_original_wallet() {
    let (s, strict_policy_id) = setup();
    issue(s, strict_policy_id);
    warp(now() + 7 * DAY + 1);
    assert_eq!(balance(s, wallet(), strict_policy_id), 0);

    s.verifier.set_bound_data(addr('expired'), "");
    assert_reverted_with_data(
        s.safe.issue(strict_policy_id, params()),
        error_with(Errors::SYBIL_DETECTED, s.verifier.nullifier()),
    );

    s.verifier.set_bound_data(wallet(), "");
    issue(s, strict_policy_id);
    assert_eq!(balance(s, wallet(), strict_policy_id), 1);
}

#[test]
fn test_same_wallet_can_reissue_after_renounce() {
    let (s, strict_policy_id) = setup();
    issue(s, strict_policy_id);
    prank(s, wallet());
    s.ledger.renounce(strict_policy_id);
    issue(s, strict_policy_id);
    assert_eq!(balance(s, wallet(), strict_policy_id), 1);
}
