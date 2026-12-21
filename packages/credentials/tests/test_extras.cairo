// SPDX-License-Identifier: Apache-2.0
// Ported from ZKPassport's code (Copyright © 2026 ZKPassport, Apache-2.0) and changed for
// Starknet. See NOTICE.

//! Added tests, not in the Solidity suite: constructor, ERC-1155/SRC5 surface, storage packing
//! seen through the contract, and the raw-balance invariant the port relies on.

use openzeppelin_interfaces::erc1155::{
    IERC1155DispatcherTrait, IERC1155MetadataURIDispatcherTrait, IERC1155SafeDispatcherTrait,
    IERC1155_ID, IERC1155_METADATA_URI_ID,
};
use openzeppelin_interfaces::introspection::{ISRC5Dispatcher, ISRC5DispatcherTrait, ISRC5_ID};
use openzeppelin_token::erc1155::ERC1155Component;
use snforge_std::{EventSpyAssertionsTrait, EventSpyTrait, spy_events};
use zkpassport_credentials::credentials::ZKPassportCredentials;
use zkpassport_credentials::credentials::ZKPassportCredentials::Errors;
use zkpassport_credentials::interfaces::{
    IZKPassportCredentialsDispatcherTrait, IZKPassportCredentialsSafeDispatcherTrait,
};
use zkpassport_credentials::logic::MAX_CREDENTIAL_DURATION;
use crate::helpers::{
    DAY, START, addr, admin, assert_reverted_with, balance, create_default_policy, create_policy_as,
    creator, default_requirements, deploy_with_mocks, domain, issue, now, prank, raw_balance,
    try_deploy_credentials, wallet, warp, zero,
};
use crate::mock_result_evaluator::{
    IMockResultEvaluatorDispatcherTrait, deploy_mock_result_evaluator,
};

#[test]
fn test_constructor_rejects_zero_admin() {
    let result = try_deploy_credentials(domain(), zero(), addr('evaluator'));
    assert_reverted_with(result, Errors::ZERO_ADDRESS);
}

#[test]
fn test_constructor_rejects_zero_policy_evaluator() {
    let result = try_deploy_credentials(domain(), admin(), zero());
    assert_reverted_with(result, Errors::ZERO_ADDRESS);
}

#[test]
fn test_constructor_sets_state() {
    let s = deploy_with_mocks();
    assert_eq!(s.ledger.domain(), domain());
    assert_eq!(s.ledger.admin(), admin());
    assert_eq!(s.ledger.policy_evaluator(), s.evaluator);
    assert!(!s.ledger.paused());
    assert_eq!(s.ledger.max_credential_duration(), MAX_CREDENTIAL_DURATION);
}

#[test]
fn test_supports_erc1155_metadata_and_src5_interfaces() {
    let s = deploy_with_mocks();
    let src5 = ISRC5Dispatcher { contract_address: s.address };
    assert!(src5.supports_interface(IERC1155_ID));
    assert!(src5.supports_interface(IERC1155_METADATA_URI_ID));
    assert!(src5.supports_interface(ISRC5_ID));
    assert!(!src5.supports_interface('unknown'));
}

#[test]
fn test_balance_of_batch_is_time_based() {
    let s = deploy_with_mocks();
    let policy_id = create_default_policy(s);
    issue(s, policy_id);
    let accounts = array![wallet(), addr('stranger'), wallet()].span();
    let ids = array![policy_id, policy_id, 999].span();
    assert_eq!(s.token.balance_of_batch(accounts, ids), array![1, 0, 0].span());

    warp(now() + 30 * DAY + 1);
    assert_eq!(s.token.balance_of_batch(accounts, ids), array![0, 0, 0].span());
}

#[test]
#[feature("safe_dispatcher")]
fn test_balance_of_batch_rejects_mismatched_lengths() {
    let s = deploy_with_mocks();
    assert_reverted_with(
        s.token_safe.balance_of_batch(array![wallet()].span(), array![].span()),
        ERC1155Component::Errors::INVALID_ARRAY_LENGTH,
    );
}

#[test]
fn test_is_approved_for_all_is_always_false() {
    let s = deploy_with_mocks();
    assert!(!s.token.is_approved_for_all(wallet(), addr('operator')));
}

/// OpenZeppelin's operator check runs before the soulbound hook, as in Solidity, where an
/// unapproved operator gets ERC1155MissingApprovalForAll rather than TokenIsSoulbound.
#[test]
#[feature("safe_dispatcher")]
fn test_transfer_by_unapproved_operator_reverts_unauthorized() {
    let s = deploy_with_mocks();
    let policy_id = create_default_policy(s);
    issue(s, policy_id);
    prank(s, addr('operator'));
    assert_reverted_with(
        s.token_safe.safe_transfer_from(wallet(), addr('receiver'), policy_id, 1, array![].span()),
        ERC1155Component::Errors::UNAUTHORIZED,
    );
}

/// The port decides mint/burn from the previous held_until instead of the raw ERC-1155 balance
/// (Solidity's `super.balanceOf`). That is only sound if the raw balance is 1 exactly when
/// held_until != 0, through every path that touches either.
#[test]
fn test_raw_balance_tracks_held_until() {
    let s = deploy_with_mocks();
    let policy_id = create_policy_as(
        s, creator(), 77, default_requirements(), DAY, "x", false, true, true, false,
    );
    let check = || {
        let expected = if s.ledger.held_until(wallet(), policy_id) != 0 {
            1
        } else {
            0
        };
        assert_eq!(raw_balance(s, wallet(), policy_id), expected);
    };
    check();
    issue(s, policy_id); // first issue mints
    check();
    issue(s, policy_id); // renewal keeps one token
    check();
    warp(now() + DAY + 1); // expired: balance_of is 0, the token is still held
    assert_eq!(balance(s, wallet(), policy_id), 0);
    check();
    issue(s, policy_id); // renewal after expiry, no second mint
    check();
    prank(s, wallet());
    s.ledger.renounce(policy_id); // renounce burns
    check();
    prank(s, creator());
    s.ledger.owner_issue(wallet(), policy_id); // owner issue mints again
    check();
    warp(now() + DAY + 1);
    prank(s, creator());
    s.ledger.ban(wallet(), policy_id); // ban of an expired credential burns
    check();
    assert_eq!(raw_balance(s, wallet(), policy_id), 0);
}

#[test]
fn test_uri_is_empty_for_unknown_policy() {
    let s = deploy_with_mocks();
    assert_eq!(s.metadata.uri(12345), "");
}

#[test]
fn test_set_metadata_url_emits_policy_metadata_url_updated() {
    let s = deploy_with_mocks();
    let policy_id = create_default_policy(s);
    prank(s, creator());
    let mut spy = spy_events();
    s.ledger.set_metadata_url(policy_id, "https://policy.example/updated");
    spy
        .assert_emitted(
            @array![
                (
                    s.address,
                    ZKPassportCredentials::Event::PolicyMetadataURLUpdated(
                        ZKPassportCredentials::PolicyMetadataURLUpdated {
                            policy_id, url: "https://policy.example/updated",
                        },
                    ),
                ),
            ],
        );
    assert_eq!(s.ledger.get_policy(policy_id).metadata_url, "https://policy.example/updated");
}

/// Requirements are stored as a length plus words: a shorter replacement must not leak the
/// tail of the longer one.
#[test]
fn test_requirements_round_trip_and_shrink() {
    let s = deploy_with_mocks();
    let result_evaluator = deploy_mock_result_evaluator();
    prank(s, admin());
    s.ledger.set_policy_evaluator(result_evaluator.contract_address);

    let mut long = array![];
    for i in 0..40_u32 {
        long.append(i.into() + 1);
    }
    let long = long.span();
    let policy_id = create_policy_as(s, creator(), 3, long, DAY, "x", false, false, false, true);
    assert_eq!(s.ledger.get_policy(policy_id).requirements, long);

    let short = array![7, 8].span();
    prank(s, creator());
    s.ledger.set_requirements(policy_id, short);
    assert_eq!(s.ledger.get_policy(policy_id).requirements, short);

    prank(s, creator());
    s.ledger.set_requirements(policy_id, array![].span());
    assert_eq!(s.ledger.get_policy(policy_id).requirements, array![].span());
}

/// The packed config keeps every flag through retire and set_credential_duration.
#[test]
fn test_policy_flags_survive_config_updates() {
    let s = deploy_with_mocks();
    let policy_id = create_policy_as(
        s, creator(), 5, default_requirements(), DAY, "x", true, true, true, true,
    );
    prank(s, creator());
    s.ledger.set_credential_duration(policy_id, MAX_CREDENTIAL_DURATION);
    prank(s, creator());
    s.ledger.retire(policy_id);

    let policy = s.ledger.get_policy(policy_id);
    assert_eq!(policy.credential_duration, MAX_CREDENTIAL_DURATION);
    assert_eq!(policy.retired_at, START);
    assert!(policy.enforce_uniqueness);
    assert!(policy.owner_issuable);
    assert!(policy.owner_bannable);
    assert!(policy.owner_editable);
}

/// Banning keeps `held_until` and `banned` (packed together) consistent.
#[test]
fn test_ban_and_unban_keep_wallet_record_consistent() {
    let s = deploy_with_mocks();
    let policy_id = create_policy_as(
        s, creator(), 6, default_requirements(), DAY, "x", false, true, true, false,
    );
    issue(s, policy_id);
    prank(s, creator());
    s.ledger.ban(wallet(), policy_id);
    assert!(s.ledger.banned(wallet(), policy_id));
    assert_eq!(s.ledger.held_until(wallet(), policy_id), 0);
    prank(s, creator());
    s.ledger.unban(wallet(), policy_id);
    assert!(!s.ledger.banned(wallet(), policy_id));
    assert_eq!(s.ledger.held_until(wallet(), policy_id), 0);
    issue(s, policy_id);
    assert_eq!(s.ledger.held_until(wallet(), policy_id), now() + DAY);
    assert!(!s.ledger.banned(wallet(), policy_id));
}

#[test]
#[feature("safe_dispatcher")]
fn test_empty_owner_issue_batch_changes_nothing() {
    let s = deploy_with_mocks();
    let policy_id = create_policy_as(
        s, creator(), 8, default_requirements(), DAY, "x", false, true, false, false,
    );
    let mut spy = spy_events();
    prank(s, creator());
    s.ledger.owner_issue_batch(array![].span(), policy_id);
    assert_eq!(spy.get_events().events.len(), 0);
    // An empty batch still runs the access checks.
    prank(s, wallet());
    assert_reverted_with(
        s.safe.owner_issue_batch(array![].span(), policy_id), Errors::NOT_OWNER_OR_ISSUER,
    );
}

/// Results from the evaluator are used as-is: custom data travels into the renewal event.
#[test]
fn test_result_evaluator_custom_data_reaches_events() {
    let s = deploy_with_mocks();
    let result_evaluator = deploy_mock_result_evaluator();
    prank(s, admin());
    s.ledger.set_policy_evaluator(result_evaluator.contract_address);
    let policy_id = create_default_policy(s);
    result_evaluator.set_result(wallet(), 1, "a custom data string longer than thirty-one bytes");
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
                            custom_data: "a custom data string longer than thirty-one bytes",
                        },
                    ),
                ),
            ],
        );
}
