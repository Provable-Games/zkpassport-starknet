// SPDX-License-Identifier: Apache-2.0
// Ported from ZKPassport's code (Copyright © 2026 ZKPassport, Apache-2.0) and changed for
// Starknet. See NOTICE.

//! Port of ZKPassportCredentials.issue.t.sol: 13 of its 17 tests, same order and names in
//! snake_case. Skipped as evaluator-specific (dev mode, freshness, chain binding):
//! test_issue_accepts_dev_mode_params, test_issue_reverts_on_stale_proof,
//! test_issue_accepts_proof_at_freshness_boundary, test_issue_reverts_when_bound_to_other_chain.

use core::num::traits::Bounded;
use snforge_std::{EventSpyAssertionsTrait, spy_events};
use zkpassport_credentials::credentials::ZKPassportCredentials;
use zkpassport_credentials::credentials::ZKPassportCredentials::Errors;
use zkpassport_credentials::interfaces::{
    IZKPassportCredentialsDispatcherTrait, IZKPassportCredentialsSafeDispatcherTrait,
};
use crate::helpers::{
    DAY, START, Setup, addr, assert_reverted_with, assert_reverted_with_data, balance,
    create_default_policy, deploy_with_mocks, domain, error_with, issue, now, params, prank, wallet,
    warp, zero,
};
use crate::mock_policy_evaluator::Errors as PolicyEvaluatorErrors;
use crate::mock_root_verifier::IMockRootVerifierDispatcherTrait;

fn setup() -> (Setup, u256) {
    let s = deploy_with_mocks();
    let policy_id = create_default_policy(s);
    (s, policy_id)
}

#[test]
fn test_issue_rejects_expiry_truncated_past_uint64() {
    let (s, policy_id) = setup();
    // Unreachable through the MAX_CREDENTIAL_DURATION bound until the block timestamp itself
    // nears u64::MAX; pin the defense-in-depth guard by warping there.
    warp(Bounded::<u64>::MAX - DAY);
    assert_reverted_with(s.safe.issue(policy_id, params()), Errors::INVALID_CREDENTIAL_DURATION);
}

#[test]
fn test_issue_creates_credential() {
    let (s, policy_id) = setup();
    let mut spy = spy_events();
    issue(s, policy_id);
    spy
        .assert_emitted(
            @array![
                (
                    s.address,
                    ZKPassportCredentials::Event::CredentialIssued(
                        ZKPassportCredentials::CredentialIssued {
                            wallet: wallet(),
                            policy_id,
                            held_until: now() + 30 * DAY,
                            custom_data: "",
                        },
                    ),
                ),
            ],
        );
    assert_eq!(s.ledger.held_until(wallet(), policy_id), now() + 30 * DAY);
    assert_eq!(balance(s, wallet(), policy_id), 1);
}

#[test]
fn test_issue_is_permissionless_for_the_caller() {
    let (s, policy_id) = setup();
    prank(s, addr('sponsor'));
    issue(s, policy_id);
    assert_eq!(balance(s, wallet(), policy_id), 1);
}

#[test]
fn test_issue_reverts_for_unknown_policy() {
    let (s, _) = setup();
    assert_reverted_with_data(
        s.safe.issue(999, params()), error_with(Errors::POLICY_NOT_FOUND, 999),
    );
}

#[test]
fn test_issue_mints_to_contract_wallet_without_receiver() {
    let (s, policy_id) = setup();
    // The mock verifier implements neither IERC1155Receiver nor SRC5/SRC6.
    let contract_wallet = s.verifier.contract_address;
    s.verifier.set_bound_data(contract_wallet, "");
    issue(s, policy_id);
    assert_eq!(balance(s, contract_wallet, policy_id), 1);
}

#[test]
fn test_issue_reverts_on_invalid_proof() {
    let (s, policy_id) = setup();
    s.verifier.set_valid(false);
    assert_reverted_with(s.safe.issue(policy_id, params()), PolicyEvaluatorErrors::INVALID_PROOF);
}

#[test]
fn test_issue_reverts_on_wrong_scope() {
    let (s, policy_id) = setup();
    s.verifier.set_scopes_ok(false);
    assert_reverted_with(s.safe.issue(policy_id, params()), PolicyEvaluatorErrors::WRONG_SCOPE);
}

#[test]
fn test_issue_credits_the_wallet_the_proof_is_bound_to() {
    let (s, policy_id) = setup();
    let bound = addr('bound');
    s.verifier.set_bound_data(bound, "");
    issue(s, policy_id);
    assert_eq!(balance(s, bound, policy_id), 1);
    assert_eq!(balance(s, wallet(), policy_id), 0);
}

#[test]
fn test_issue_reverts_when_proof_binds_no_wallet() {
    let (s, policy_id) = setup();
    s.verifier.set_bound_data(zero(), "");
    assert_reverted_with(s.safe.issue(policy_id, params()), Errors::ZERO_ADDRESS);
}

#[test]
fn test_issue_emits_bound_custom_data() {
    let (s, policy_id) = setup();
    s.verifier.set_bound_data(wallet(), "customer:123");
    let mut spy = spy_events();
    issue(s, policy_id);
    spy
        .assert_emitted(
            @array![
                (
                    s.address,
                    ZKPassportCredentials::Event::CredentialIssued(
                        ZKPassportCredentials::CredentialIssued {
                            wallet: wallet(),
                            policy_id,
                            held_until: now() + 30 * DAY,
                            custom_data: "customer:123",
                        },
                    ),
                ),
            ],
        );
    assert_eq!(balance(s, wallet(), policy_id), 1);
}

#[test]
fn test_renewal_emits_bound_custom_data() {
    let (s, policy_id) = setup();
    issue(s, policy_id);
    s.verifier.set_bound_data(wallet(), "customer:123");
    let mut spy = spy_events();
    issue(s, policy_id);
    spy
        .assert_emitted(
            @array![
                (
                    s.address,
                    ZKPassportCredentials::Event::CredentialRenewed(
                        ZKPassportCredentials::CredentialRenewed {
                            wallet: wallet(),
                            policy_id,
                            held_until: START + 30 * DAY,
                            custom_data: "customer:123",
                        },
                    ),
                ),
            ],
        );
}

#[test]
fn test_issue_passes_contract_owned_scopes_to_verifier() {
    let (s, policy_id) = setup();
    s.verifier.set_expected_scopes(domain(), s.ledger.policy_scope(policy_id));
    issue(s, policy_id);
    assert_eq!(balance(s, wallet(), policy_id), 1);
}

#[test]
fn test_issue_reverts_when_scopes_do_not_match() {
    let (s, policy_id) = setup();
    s.verifier.set_expected_scopes("evil.example", s.ledger.policy_scope(policy_id));
    assert_reverted_with(s.safe.issue(policy_id, params()), PolicyEvaluatorErrors::WRONG_SCOPE);
}
