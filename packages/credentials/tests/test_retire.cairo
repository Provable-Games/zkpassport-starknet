// SPDX-License-Identifier: Apache-2.0
// Ported from ZKPassport's code (Copyright © 2026 ZKPassport, Apache-2.0) and changed for
// Starknet. See NOTICE.

//! Port of ZKPassportCredentials.retire.t.sol (8 tests, same order and names in snake_case).

use snforge_std::{EventSpyAssertionsTrait, spy_events};
use zkpassport_credentials::credentials::ZKPassportCredentials;
use zkpassport_credentials::credentials::ZKPassportCredentials::Errors;
use zkpassport_credentials::interfaces::{
    IZKPassportCredentialsDispatcherTrait, IZKPassportCredentialsSafeDispatcherTrait,
};
use crate::helpers::{
    Setup, admin, assert_reverted_with, assert_reverted_with_data, balance, create_default_policy,
    creator, deploy_with_mocks, error_with, issue, now, params, prank, wallet, warp,
};

fn setup() -> (Setup, u256) {
    let s = deploy_with_mocks();
    let policy_id = create_default_policy(s);
    (s, policy_id)
}

#[test]
fn test_owner_can_retire() {
    let (s, policy_id) = setup();
    prank(s, creator());
    let mut spy = spy_events();
    s.ledger.retire(policy_id);
    spy
        .assert_emitted(
            @array![
                (
                    s.address,
                    ZKPassportCredentials::Event::PolicyRetired(
                        ZKPassportCredentials::PolicyRetired { policy_id },
                    ),
                ),
            ],
        );
    assert_eq!(s.ledger.get_policy(policy_id).retired_at, now());
}

#[test]
fn test_non_owner_cannot_retire() {
    let (s, policy_id) = setup();
    prank(s, wallet());
    assert_reverted_with(s.safe.retire(policy_id), Errors::NOT_POLICY_OWNER);

    prank(s, admin());
    assert_reverted_with(s.safe.retire(policy_id), Errors::NOT_POLICY_OWNER);
}

#[test]
fn test_retire_twice_reverts() {
    let (s, policy_id) = setup();
    prank(s, creator());
    s.ledger.retire(policy_id);
    prank(s, creator());
    assert_reverted_with_data(
        s.safe.retire(policy_id), error_with(Errors::POLICY_RETIRED, policy_id),
    );
}

#[test]
fn test_retire_unknown_policy_reverts() {
    let (s, _) = setup();
    prank(s, creator());
    assert_reverted_with(s.safe.retire(999), Errors::NOT_POLICY_OWNER);
}

#[test]
fn test_issue_reverts_for_retired_policy() {
    let (s, policy_id) = setup();
    prank(s, creator());
    s.ledger.retire(policy_id);
    assert_reverted_with_data(
        s.safe.issue(policy_id, params()), error_with(Errors::POLICY_RETIRED, policy_id),
    );
}

#[test]
fn test_renewal_reverts_after_retirement() {
    let (s, policy_id) = setup();
    issue(s, policy_id);
    prank(s, creator());
    s.ledger.retire(policy_id);
    assert_reverted_with_data(
        s.safe.issue(policy_id, params()), error_with(Errors::POLICY_RETIRED, policy_id),
    );
}

#[test]
fn test_existing_credential_survives_retirement_until_expiry() {
    let (s, policy_id) = setup();
    issue(s, policy_id);
    prank(s, creator());
    s.ledger.retire(policy_id);

    assert_eq!(balance(s, wallet(), policy_id), 1);

    warp(s.ledger.held_until(wallet(), policy_id) + 1);
    assert_eq!(balance(s, wallet(), policy_id), 0);
}

#[test]
fn test_renounce_still_works_after_retirement() {
    let (s, policy_id) = setup();
    issue(s, policy_id);
    prank(s, creator());
    s.ledger.retire(policy_id);
    prank(s, wallet());
    s.ledger.renounce(policy_id);
    assert_eq!(s.ledger.held_until(wallet(), policy_id), 0);
}
