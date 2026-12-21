// SPDX-License-Identifier: Apache-2.0
// Ported from ZKPassport's code (Copyright © 2026 ZKPassport, Apache-2.0) and changed for
// Starknet. See NOTICE.

//! Port of ZKPassportCredentials.credential.t.sol (9 tests, same order and names in
//! snake_case).

use openzeppelin_interfaces::erc1155::IERC1155SafeDispatcherTrait;
use openzeppelin_token::erc1155::ERC1155Component;
use snforge_std::{EventSpyAssertionsTrait, EventSpyTrait, spy_events, test_address};
use zkpassport_credentials::credentials::ZKPassportCredentials;
use zkpassport_credentials::credentials::ZKPassportCredentials::Errors;
use zkpassport_credentials::interfaces::{
    IZKPassportCredentialsDispatcherTrait, IZKPassportCredentialsSafeDispatcherTrait,
};
use crate::helpers::{
    DAY, Setup, addr, assert_reverted_with, balance, create_default_policy, deploy_with_mocks,
    issue, now, prank, wallet, warp, zero,
};

/// `setUp()`: a default policy with a credential issued to `wallet`.
fn setup() -> (Setup, u256) {
    let s = deploy_with_mocks();
    let policy_id = create_default_policy(s);
    issue(s, policy_id);
    (s, policy_id)
}

#[test]
fn test_balance_is_one_until_held_until_inclusive() {
    let (s, policy_id) = setup();
    warp(s.ledger.held_until(wallet(), policy_id));
    assert_eq!(balance(s, wallet(), policy_id), 1);
}

#[test]
fn test_balance_is_zero_after_expiry() {
    let (s, policy_id) = setup();
    warp(s.ledger.held_until(wallet(), policy_id) + 1);
    assert_eq!(balance(s, wallet(), policy_id), 0);
}

#[test]
fn test_renew_after_expiry_extends_without_double_mint() {
    let (s, policy_id) = setup();
    warp(s.ledger.held_until(wallet(), policy_id) + 1);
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
                            held_until: now() + 30 * DAY,
                            custom_data: "",
                        },
                    ),
                ),
            ],
        );
    // No TransferSingle was emitted (no double mint after expiry)
    let events = spy.get_events();
    for (from, event) in events.events.span() {
        if *from == s.address {
            assert!(
                *event.keys.at(0) != selector!("TransferSingle"),
                "No TransferSingle should be emitted on renewal",
            );
        }
    }
    assert_eq!(balance(s, wallet(), policy_id), 1);
}

#[test]
#[feature("safe_dispatcher")]
fn test_transfers_revert() {
    let (s, policy_id) = setup();
    prank(s, wallet());
    assert_reverted_with(
        s.token_safe.safe_transfer_from(wallet(), addr('receiver'), policy_id, 1, array![].span()),
        Errors::TOKEN_IS_SOULBOUND,
    );
}

#[test]
#[feature("safe_dispatcher")]
fn test_batch_transfers_revert() {
    let (s, policy_id) = setup();
    prank(s, wallet());
    assert_reverted_with(
        s
            .token_safe
            .safe_batch_transfer_from(
                wallet(),
                addr('receiver'),
                array![policy_id].span(),
                array![1].span(),
                array![].span(),
            ),
        Errors::TOKEN_IS_SOULBOUND,
    );
}

#[test]
#[feature("safe_dispatcher")]
fn test_approvals_revert() {
    let (s, _) = setup();
    prank(s, wallet());
    assert_reverted_with(
        s.token_safe.set_approval_for_all(addr('operator'), true), Errors::TOKEN_IS_SOULBOUND,
    );
}

#[test]
fn test_holder_can_renounce() {
    let (s, policy_id) = setup();
    prank(s, wallet());
    let mut spy = spy_events();
    s.ledger.renounce(policy_id);
    spy
        .assert_emitted(
            @array![
                (
                    s.address,
                    ZKPassportCredentials::Event::CredentialRenounced(
                        ZKPassportCredentials::CredentialRenounced { wallet: wallet(), policy_id },
                    ),
                ),
            ],
        );
    assert_eq!(balance(s, wallet(), policy_id), 0);
    assert_eq!(s.ledger.held_until(wallet(), policy_id), 0);
}

#[test]
fn test_renounce_without_credential_reverts() {
    let (s, policy_id) = setup();
    prank(s, addr('stranger'));
    assert_reverted_with(s.safe.renounce(policy_id), Errors::NOTHING_TO_RENOUNCE);
}

#[test]
fn test_reissue_after_renounce_works() {
    let (s, policy_id) = setup();
    prank(s, wallet());
    s.ledger.renounce(policy_id);
    let mut spy = spy_events();
    issue(s, policy_id);
    spy
        .assert_emitted(
            @array![
                (
                    s.address,
                    ZKPassportCredentials::Event::ERC1155Event(
                        ERC1155Component::Event::TransferSingle(
                            ERC1155Component::TransferSingle {
                                operator: test_address(),
                                from: zero(),
                                to: wallet(),
                                id: policy_id,
                                value: 1,
                            },
                        ),
                    ),
                ),
            ],
        );
    assert_eq!(balance(s, wallet(), policy_id), 1);
}
