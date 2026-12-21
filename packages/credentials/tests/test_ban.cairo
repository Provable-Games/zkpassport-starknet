// SPDX-License-Identifier: Apache-2.0
// Ported from ZKPassport's code (Copyright © 2026 ZKPassport, Apache-2.0) and changed for
// Starknet. See NOTICE.

//! Port of ZKPassportCredentials.ban.t.sol (25 tests, same order and names in snake_case).

use snforge_std::{EventSpyAssertionsTrait, EventSpyTrait, spy_events};
use starknet::ContractAddress;
use zkpassport_credentials::credentials::ZKPassportCredentials;
use zkpassport_credentials::credentials::ZKPassportCredentials::Errors;
use zkpassport_credentials::interfaces::{
    IZKPassportCredentialsDispatcherTrait, IZKPassportCredentialsSafeDispatcherTrait,
};
use crate::helpers::{
    DAY, Setup, addr, admin, assert_reverted_with, assert_reverted_with_data, balance,
    create_default_policy, create_policy_as, creator, default_requirements, deploy_with_mocks,
    error_with, issue, params, prank, wallet, warp,
};
use crate::mock_root_verifier::IMockRootVerifierDispatcherTrait;

fn issuer() -> ContractAddress {
    addr('issuer')
}

fn other_wallet() -> ContractAddress {
    addr('otherWallet')
}

#[derive(Drop, Copy)]
struct Ctx {
    s: Setup,
    bannable_policy_id: u256,
    proof_only_policy_id: u256,
}

/// `setUp()`: an owner-issuable, owner-bannable policy with a credential issued to `wallet`,
/// and a default proof-only policy.
fn setup() -> Ctx {
    let s = deploy_with_mocks();
    let bannable_policy_id = create_policy_as(
        s,
        creator(),
        41,
        default_requirements(),
        30 * DAY,
        "https://policy.example/bannable",
        false,
        true,
        true,
        false,
    );
    let proof_only_policy_id = create_default_policy(s);
    issue(s, bannable_policy_id);
    Ctx { s, bannable_policy_id, proof_only_policy_id }
}

fn add_issuer(c: Ctx, account: ContractAddress) {
    prank(c.s, creator());
    c.s.ledger.add_issuer(account, c.bannable_policy_id);
}

fn both_wallets() -> Span<ContractAddress> {
    array![wallet(), other_wallet()].span()
}

#[test]
fn test_ban_removes_standing_credential_immediately() {
    let c = setup();
    let s = c.s;
    prank(s, creator());
    let mut spy = spy_events();
    s.ledger.ban(wallet(), c.bannable_policy_id);
    spy
        .assert_emitted(
            @array![
                (
                    s.address,
                    ZKPassportCredentials::Event::WalletBanned(
                        ZKPassportCredentials::WalletBanned {
                            wallet: wallet(), policy_id: c.bannable_policy_id,
                        },
                    ),
                ),
            ],
        );
    assert!(s.ledger.banned(wallet(), c.bannable_policy_id));
    assert_eq!(balance(s, wallet(), c.bannable_policy_id), 0);
    assert_eq!(s.ledger.held_until(wallet(), c.bannable_policy_id), 0);
}

#[test]
fn test_ban_clears_an_expired_credential_record() {
    let c = setup();
    let s = c.s;
    warp(s.ledger.held_until(wallet(), c.bannable_policy_id) + 1);
    prank(s, creator());
    s.ledger.ban(wallet(), c.bannable_policy_id);
    assert_eq!(s.ledger.held_until(wallet(), c.bannable_policy_id), 0);
}

#[test]
fn test_ban_works_without_live_credential() {
    let c = setup();
    let s = c.s;
    // The would-be front-run: the holder renounces ahead of the owner's ban. The ban
    // does not depend on a live credential, so it lands regardless of the ordering.
    prank(s, wallet());
    s.ledger.renounce(c.bannable_policy_id);
    prank(s, creator());
    let mut spy = spy_events();
    s.ledger.ban(wallet(), c.bannable_policy_id);
    spy
        .assert_emitted(
            @array![
                (
                    s.address,
                    ZKPassportCredentials::Event::WalletBanned(
                        ZKPassportCredentials::WalletBanned {
                            wallet: wallet(), policy_id: c.bannable_policy_id,
                        },
                    ),
                ),
            ],
        );
    assert!(s.ledger.banned(wallet(), c.bannable_policy_id));
    assert_reverted_with(s.safe.issue(c.bannable_policy_id, params()), Errors::WALLET_BANNED);
}

#[test]
fn test_banned_wallet_cannot_be_owner_issued() {
    let c = setup();
    let s = c.s;
    prank(s, creator());
    s.ledger.ban(wallet(), c.bannable_policy_id);
    prank(s, creator());
    assert_reverted_with(s.safe.owner_issue(wallet(), c.bannable_policy_id), Errors::WALLET_BANNED);
}

#[test]
fn test_ban_on_unique_policy_keeps_the_document_bound() {
    let c = setup();
    let s = c.s;
    let unique_policy_id = create_policy_as(
        s,
        creator(),
        42,
        default_requirements(),
        30 * DAY,
        "https://policy.example/bannable-unique",
        true,
        false,
        true,
        false,
    );
    issue(s, unique_policy_id);
    prank(s, creator());
    s.ledger.ban(wallet(), unique_policy_id);

    // The binding outlives the ban, so the banned document cannot return through another wallet.
    s.verifier.set_bound_data(addr('other'), "");
    assert_reverted_with_data(
        s.safe.issue(unique_policy_id, params()),
        error_with(Errors::SYBIL_DETECTED, s.verifier.nullifier()),
    );

    prank(s, creator());
    s.ledger.unban(wallet(), unique_policy_id);
    s.verifier.set_bound_data(wallet(), "");
    issue(s, unique_policy_id);
    assert_eq!(balance(s, wallet(), unique_policy_id), 1);
}

#[test]
fn test_ban_requires_owner_bannable_policy() {
    let c = setup();
    prank(c.s, creator());
    assert_reverted_with(c.s.safe.ban(wallet(), c.proof_only_policy_id), Errors::NOT_BANNABLE);
}

#[test]
fn test_others_cannot_ban() {
    let c = setup();
    prank(c.s, wallet());
    assert_reverted_with(c.s.safe.ban(wallet(), c.bannable_policy_id), Errors::NOT_OWNER_OR_ISSUER);
}

#[test]
fn test_ban_when_already_banned_reverts() {
    let c = setup();
    prank(c.s, creator());
    c.s.ledger.ban(wallet(), c.bannable_policy_id);
    prank(c.s, creator());
    assert_reverted_with(c.s.safe.ban(wallet(), c.bannable_policy_id), Errors::WALLET_BANNED);
}

#[test]
fn test_renounce_does_not_ban() {
    let c = setup();
    let s = c.s;
    prank(s, wallet());
    s.ledger.renounce(c.bannable_policy_id);
    assert!(!s.ledger.banned(wallet(), c.bannable_policy_id));
    issue(s, c.bannable_policy_id);
    assert_eq!(balance(s, wallet(), c.bannable_policy_id), 1);
}

#[test]
fn test_owner_renounce_does_not_ban() {
    let c = setup();
    let s = c.s;
    prank(s, creator());
    s.ledger.owner_issue(creator(), c.bannable_policy_id);
    prank(s, creator());
    s.ledger.renounce(c.bannable_policy_id);
    assert!(!s.ledger.banned(creator(), c.bannable_policy_id));
}

#[test]
fn test_unban_restores_issuance() {
    let c = setup();
    let s = c.s;
    prank(s, creator());
    s.ledger.ban(wallet(), c.bannable_policy_id);
    prank(s, creator());
    let mut spy = spy_events();
    s.ledger.unban(wallet(), c.bannable_policy_id);
    spy
        .assert_emitted(
            @array![
                (
                    s.address,
                    ZKPassportCredentials::Event::WalletUnbanned(
                        ZKPassportCredentials::WalletUnbanned {
                            wallet: wallet(), policy_id: c.bannable_policy_id,
                        },
                    ),
                ),
            ],
        );
    issue(s, c.bannable_policy_id);
    assert_eq!(balance(s, wallet(), c.bannable_policy_id), 1);
}

#[test]
fn test_others_cannot_unban() {
    let c = setup();
    prank(c.s, creator());
    c.s.ledger.ban(wallet(), c.bannable_policy_id);
    prank(c.s, wallet());
    assert_reverted_with(
        c.s.safe.unban(wallet(), c.bannable_policy_id), Errors::NOT_OWNER_OR_ISSUER,
    );
}

#[test]
fn test_unban_when_not_banned_reverts() {
    let c = setup();
    prank(c.s, creator());
    assert_reverted_with(c.s.safe.unban(wallet(), c.bannable_policy_id), Errors::NOT_BANNED);
}

#[test]
fn test_holder_can_renounce_on_non_bannable_policy() {
    let c = setup();
    let s = c.s;
    issue(s, c.proof_only_policy_id);
    prank(s, wallet());
    s.ledger.renounce(c.proof_only_policy_id);
    assert_eq!(s.ledger.held_until(wallet(), c.proof_only_policy_id), 0);
    assert!(!s.ledger.banned(wallet(), c.proof_only_policy_id));
}

#[test]
fn test_stores_owner_bannable_flag() {
    let c = setup();
    assert!(c.s.ledger.get_policy(c.bannable_policy_id).owner_bannable);
    assert!(!c.s.ledger.get_policy(c.proof_only_policy_id).owner_bannable);
}

#[test]
fn test_issuer_can_ban_and_unban() {
    let c = setup();
    let s = c.s;
    add_issuer(c, issuer());

    prank(s, issuer());
    s.ledger.ban(wallet(), c.bannable_policy_id);
    assert!(s.ledger.banned(wallet(), c.bannable_policy_id));
    assert_eq!(balance(s, wallet(), c.bannable_policy_id), 0);

    prank(s, issuer());
    s.ledger.unban(wallet(), c.bannable_policy_id);
    assert!(!s.ledger.banned(wallet(), c.bannable_policy_id));
}

#[test]
fn test_removed_issuer_cannot_ban() {
    let c = setup();
    let s = c.s;
    add_issuer(c, issuer());
    prank(s, creator());
    s.ledger.remove_issuer(issuer(), c.bannable_policy_id);

    prank(s, issuer());
    assert_reverted_with(s.safe.ban(wallet(), c.bannable_policy_id), Errors::NOT_OWNER_OR_ISSUER);
}

#[test]
fn test_ban_batch_bans_every_wallet_and_removes_their_credentials() {
    let c = setup();
    let s = c.s;
    prank(s, creator());
    s.ledger.owner_issue(other_wallet(), c.bannable_policy_id);

    prank(s, creator());
    s.ledger.ban_batch(both_wallets(), c.bannable_policy_id);

    assert!(s.ledger.banned(wallet(), c.bannable_policy_id));
    assert!(s.ledger.banned(other_wallet(), c.bannable_policy_id));
    assert_eq!(balance(s, wallet(), c.bannable_policy_id), 0);
    assert_eq!(balance(s, other_wallet(), c.bannable_policy_id), 0);
}

#[test]
fn test_ban_batch_skips_banned_wallets() {
    let c = setup();
    let s = c.s;
    prank(s, creator());
    s.ledger.ban(wallet(), c.bannable_policy_id);

    let mut spy = spy_events();
    prank(s, creator());
    s.ledger.ban_batch(both_wallets(), c.bannable_policy_id);

    let events = spy.get_events().events;
    assert_eq!(events.len(), 1);
    let (_, event) = events.at(0);
    assert_eq!(*event.keys.at(0), selector!("WalletBanned"));
    assert_eq!(*event.keys.at(1), other_wallet().into());
    assert!(s.ledger.banned(other_wallet(), c.bannable_policy_id));
}

#[test]
fn test_ban_batch_requires_owner_bannable_policy() {
    let c = setup();
    prank(c.s, creator());
    assert_reverted_with(
        c.s.safe.ban_batch(both_wallets(), c.proof_only_policy_id), Errors::NOT_BANNABLE,
    );
}

#[test]
fn test_unban_batch_skips_wallets_not_banned() {
    let c = setup();
    let s = c.s;
    prank(s, creator());
    s.ledger.ban(wallet(), c.bannable_policy_id);

    let mut spy = spy_events();
    prank(s, creator());
    s.ledger.unban_batch(both_wallets(), c.bannable_policy_id);

    let events = spy.get_events().events;
    assert_eq!(events.len(), 1);
    let (_, event) = events.at(0);
    assert_eq!(*event.keys.at(0), selector!("WalletUnbanned"));
    assert_eq!(*event.keys.at(1), wallet().into());
    assert!(!s.ledger.banned(wallet(), c.bannable_policy_id));
}

#[test]
fn test_issuer_can_ban_and_unban_in_batches() {
    let c = setup();
    let s = c.s;
    add_issuer(c, issuer());

    prank(s, issuer());
    s.ledger.ban_batch(both_wallets(), c.bannable_policy_id);
    assert!(s.ledger.banned(wallet(), c.bannable_policy_id));
    assert!(s.ledger.banned(other_wallet(), c.bannable_policy_id));

    prank(s, issuer());
    s.ledger.unban_batch(both_wallets(), c.bannable_policy_id);
    assert!(!s.ledger.banned(wallet(), c.bannable_policy_id));
    assert!(!s.ledger.banned(other_wallet(), c.bannable_policy_id));
}

#[test]
fn test_others_cannot_ban_or_unban_in_batches() {
    let c = setup();
    prank(c.s, wallet());
    assert_reverted_with(
        c.s.safe.ban_batch(both_wallets(), c.bannable_policy_id), Errors::NOT_OWNER_OR_ISSUER,
    );

    prank(c.s, wallet());
    assert_reverted_with(
        c.s.safe.unban_batch(both_wallets(), c.bannable_policy_id), Errors::NOT_OWNER_OR_ISSUER,
    );
}

#[test]
fn test_ban_and_unban_batches_work_while_paused() {
    let c = setup();
    let s = c.s;
    prank(s, admin());
    s.ledger.pause();

    prank(s, creator());
    s.ledger.ban_batch(both_wallets(), c.bannable_policy_id);
    assert!(s.ledger.banned(wallet(), c.bannable_policy_id));
    assert_eq!(balance(s, wallet(), c.bannable_policy_id), 0);

    prank(s, creator());
    s.ledger.unban_batch(both_wallets(), c.bannable_policy_id);
    assert!(!s.ledger.banned(wallet(), c.bannable_policy_id));
}

#[test]
fn test_empty_ban_and_unban_batches_change_nothing() {
    let c = setup();
    let s = c.s;
    let mut spy = spy_events();
    prank(s, creator());
    s.ledger.ban_batch(array![].span(), c.bannable_policy_id);
    prank(s, creator());
    s.ledger.unban_batch(array![].span(), c.bannable_policy_id);
    assert_eq!(spy.get_events().events.len(), 0);
}
