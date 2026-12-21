// SPDX-License-Identifier: Apache-2.0
// Ported from ZKPassport's code (Copyright © 2026 ZKPassport, Apache-2.0) and changed for
// Starknet. See NOTICE.

//! Port of ZKPassportCredentials.ownerIssue.t.sol (28 tests, same order and names in
//! snake_case).

use snforge_std::{EventSpyAssertionsTrait, spy_events};
use starknet::ContractAddress;
use zkpassport_credentials::credentials::ZKPassportCredentials;
use zkpassport_credentials::credentials::ZKPassportCredentials::Errors;
use zkpassport_credentials::interfaces::{
    IZKPassportCredentialsDispatcherTrait, IZKPassportCredentialsSafeDispatcherTrait,
};
use crate::helpers::{
    DAY, Setup, addr, admin, assert_reverted_with, assert_reverted_with_data, balance,
    create_default_policy, create_policy_as, creator, default_requirements, deploy_with_mocks,
    error_with, issue, now, prank, wallet, warp, zero,
};

fn recipient() -> ContractAddress {
    addr('recipient')
}

fn other_recipient() -> ContractAddress {
    addr('other recipient')
}

fn issuer() -> ContractAddress {
    addr('issuer')
}

#[derive(Drop, Copy)]
struct Ctx {
    s: Setup,
    owner_issuable_policy_id: u256,
    proof_only_policy_id: u256,
}

/// `setUp()`: a unique, owner-issuable, owner-bannable 7-day policy and a default proof-only
/// policy.
fn setup() -> Ctx {
    let s = deploy_with_mocks();
    let owner_issuable_policy_id = create_policy_as(
        s,
        creator(),
        31,
        default_requirements(),
        7 * DAY,
        "https://policy.example/owner-issuable",
        true,
        true,
        true,
        false,
    );
    let proof_only_policy_id = create_default_policy(s);
    Ctx { s, owner_issuable_policy_id, proof_only_policy_id }
}

fn add_issuer(c: Ctx, account: ContractAddress) {
    prank(c.s, creator());
    c.s.ledger.add_issuer(account, c.owner_issuable_policy_id);
}

fn issued_by(
    s: Setup, wallet: ContractAddress, policy_id: u256, issuer: ContractAddress, held_until: u64,
) -> (ContractAddress, ZKPassportCredentials::Event) {
    (
        s.address,
        ZKPassportCredentials::Event::CredentialIssuedBy(
            ZKPassportCredentials::CredentialIssuedBy { wallet, policy_id, issuer, held_until },
        ),
    )
}

#[test]
fn test_owner_can_issue_without_proof() {
    let c = setup();
    let s = c.s;
    prank(s, creator());
    let mut spy = spy_events();
    s.ledger.owner_issue(recipient(), c.owner_issuable_policy_id);
    spy
        .assert_emitted(
            @array![
                issued_by(s, recipient(), c.owner_issuable_policy_id, creator(), now() + 7 * DAY),
            ],
        );
    assert_eq!(balance(s, recipient(), c.owner_issuable_policy_id), 1);
    assert_eq!(s.ledger.held_until(recipient(), c.owner_issuable_policy_id), now() + 7 * DAY);
}

#[test]
fn test_owner_issue_again_extends_held_until() {
    let c = setup();
    let s = c.s;
    prank(s, creator());
    s.ledger.owner_issue(recipient(), c.owner_issuable_policy_id);
    warp(now() + 3 * DAY);
    prank(s, creator());
    s.ledger.owner_issue(recipient(), c.owner_issuable_policy_id);
    assert_eq!(s.ledger.held_until(recipient(), c.owner_issuable_policy_id), now() + 7 * DAY);
    assert_eq!(balance(s, recipient(), c.owner_issuable_policy_id), 1);
}

#[test]
fn test_owner_issue_reverts_on_proof_only_policy() {
    let c = setup();
    prank(c.s, creator());
    assert_reverted_with(
        c.s.safe.owner_issue(recipient(), c.proof_only_policy_id), Errors::NOT_ISSUABLE_BY_OWNER,
    );
}

#[test]
fn test_others_cannot_owner_issue() {
    let c = setup();
    prank(c.s, wallet());
    assert_reverted_with(
        c.s.safe.owner_issue(recipient(), c.owner_issuable_policy_id), Errors::NOT_OWNER_OR_ISSUER,
    );
}

#[test]
fn test_owner_issue_reverts_when_paused() {
    let c = setup();
    prank(c.s, admin());
    c.s.ledger.pause();
    prank(c.s, creator());
    assert_reverted_with(
        c.s.safe.owner_issue(recipient(), c.owner_issuable_policy_id), Errors::PAUSED,
    );
}

#[test]
fn test_owner_issue_reverts_when_retired() {
    let c = setup();
    prank(c.s, creator());
    c.s.ledger.retire(c.owner_issuable_policy_id);
    prank(c.s, creator());
    assert_reverted_with_data(
        c.s.safe.owner_issue(recipient(), c.owner_issuable_policy_id),
        error_with(Errors::POLICY_RETIRED, c.owner_issuable_policy_id),
    );
}

#[test]
fn test_owner_issue_reverts_on_zero_recipient() {
    let c = setup();
    prank(c.s, creator());
    assert_reverted_with(
        c.s.safe.owner_issue(zero(), c.owner_issuable_policy_id), Errors::ZERO_ADDRESS,
    );
}

#[test]
fn test_owner_issue_does_not_bind_nullifiers() {
    let c = setup();
    let s = c.s;
    prank(s, creator());
    s.ledger.owner_issue(recipient(), c.owner_issuable_policy_id);
    // The document that proves afterwards is unaffected by the owner issuance: its
    // nullifier is unbound and issues to the proof-bound wallet normally.
    issue(s, c.owner_issuable_policy_id);
    assert_eq!(balance(s, wallet(), c.owner_issuable_policy_id), 1);
    assert_eq!(balance(s, recipient(), c.owner_issuable_policy_id), 1);
}

#[test]
fn test_owner_can_ban_an_owner_issued_credential() {
    let c = setup();
    let s = c.s;
    prank(s, creator());
    s.ledger.owner_issue(recipient(), c.owner_issuable_policy_id);
    prank(s, creator());
    s.ledger.ban(recipient(), c.owner_issuable_policy_id);
    assert_eq!(balance(s, recipient(), c.owner_issuable_policy_id), 0);
}

#[test]
fn test_stores_owner_issuable_flag() {
    let c = setup();
    assert!(c.s.ledger.get_policy(c.owner_issuable_policy_id).owner_issuable);
    assert!(!c.s.ledger.get_policy(c.proof_only_policy_id).owner_issuable);
}

#[test]
fn test_add_issuer_stores_issuer() {
    let c = setup();
    let s = c.s;
    let mut spy = spy_events();
    add_issuer(c, issuer());
    spy
        .assert_emitted(
            @array![
                (
                    s.address,
                    ZKPassportCredentials::Event::IssuerAdded(
                        ZKPassportCredentials::IssuerAdded {
                            policy_id: c.owner_issuable_policy_id, issuer: issuer(),
                        },
                    ),
                ),
            ],
        );

    assert!(s.ledger.is_issuer(issuer(), c.owner_issuable_policy_id));
}

#[test]
fn test_issuer_of_one_policy_cannot_issue_for_another() {
    let c = setup();
    let s = c.s;
    let other_policy_id = create_policy_as(
        s,
        creator(),
        32,
        default_requirements(),
        7 * DAY,
        "https://policy.example/other-owner-issuable",
        false,
        true,
        false,
        false,
    );
    add_issuer(c, issuer());

    assert!(!s.ledger.is_issuer(issuer(), other_policy_id));
    prank(s, issuer());
    assert_reverted_with(
        s.safe.owner_issue(recipient(), other_policy_id), Errors::NOT_OWNER_OR_ISSUER,
    );
}

#[test]
fn test_issuer_can_issue_without_proof() {
    let c = setup();
    let s = c.s;
    add_issuer(c, issuer());

    prank(s, issuer());
    let mut spy = spy_events();
    s.ledger.owner_issue(recipient(), c.owner_issuable_policy_id);
    spy
        .assert_emitted(
            @array![
                issued_by(s, recipient(), c.owner_issuable_policy_id, issuer(), now() + 7 * DAY),
            ],
        );
    assert_eq!(balance(s, recipient(), c.owner_issuable_policy_id), 1);
}

#[test]
fn test_add_issuer_reverts_on_proof_only_policy() {
    let c = setup();
    prank(c.s, creator());
    assert_reverted_with(
        c.s.safe.add_issuer(issuer(), c.proof_only_policy_id), Errors::NOT_ISSUABLE_BY_OWNER,
    );
}

#[test]
fn test_add_issuer_reverts_on_zero_address() {
    let c = setup();
    prank(c.s, creator());
    assert_reverted_with(
        c.s.safe.add_issuer(zero(), c.owner_issuable_policy_id), Errors::ZERO_ADDRESS,
    );
}

#[test]
fn test_add_issuer_reverts_on_existing_issuer() {
    let c = setup();
    add_issuer(c, issuer());
    prank(c.s, creator());
    assert_reverted_with(
        c.s.safe.add_issuer(issuer(), c.owner_issuable_policy_id), Errors::ALREADY_ISSUER,
    );
}

#[test]
fn test_only_policy_owner_can_manage_issuers() {
    let c = setup();
    let s = c.s;
    add_issuer(c, issuer());

    prank(s, issuer());
    assert_reverted_with(
        s.safe.add_issuer(addr('another issuer'), c.owner_issuable_policy_id),
        Errors::NOT_POLICY_OWNER,
    );

    prank(s, issuer());
    assert_reverted_with(
        s.safe.remove_issuer(issuer(), c.owner_issuable_policy_id), Errors::NOT_POLICY_OWNER,
    );
}

#[test]
fn test_removed_issuer_cannot_issue() {
    let c = setup();
    let s = c.s;
    add_issuer(c, issuer());

    prank(s, creator());
    let mut spy = spy_events();
    s.ledger.remove_issuer(issuer(), c.owner_issuable_policy_id);
    spy
        .assert_emitted(
            @array![
                (
                    s.address,
                    ZKPassportCredentials::Event::IssuerRemoved(
                        ZKPassportCredentials::IssuerRemoved {
                            policy_id: c.owner_issuable_policy_id, issuer: issuer(),
                        },
                    ),
                ),
            ],
        );

    prank(s, issuer());
    assert_reverted_with(
        s.safe.owner_issue(recipient(), c.owner_issuable_policy_id), Errors::NOT_OWNER_OR_ISSUER,
    );
    assert!(!s.ledger.is_issuer(issuer(), c.owner_issuable_policy_id));
}

#[test]
fn test_remove_issuer_keeps_the_other_issuers() {
    let c = setup();
    let s = c.s;
    let second_issuer = addr('second issuer');
    let third_issuer = addr('third issuer');
    add_issuer(c, issuer());
    add_issuer(c, second_issuer);
    add_issuer(c, third_issuer);

    prank(s, creator());
    s.ledger.remove_issuer(issuer(), c.owner_issuable_policy_id);

    assert!(s.ledger.is_issuer(second_issuer, c.owner_issuable_policy_id));
    assert!(s.ledger.is_issuer(third_issuer, c.owner_issuable_policy_id));
    prank(s, second_issuer);
    s.ledger.owner_issue(recipient(), c.owner_issuable_policy_id);
    prank(s, third_issuer);
    s.ledger.owner_issue(recipient(), c.owner_issuable_policy_id);
}

#[test]
fn test_remove_issuer_reverts_when_not_an_issuer() {
    let c = setup();
    prank(c.s, creator());
    assert_reverted_with(
        c.s.safe.remove_issuer(issuer(), c.owner_issuable_policy_id), Errors::NOT_ISSUER,
    );
}

#[test]
fn test_removing_an_issuer_keeps_its_credentials() {
    let c = setup();
    let s = c.s;
    add_issuer(c, issuer());
    prank(s, issuer());
    s.ledger.owner_issue(recipient(), c.owner_issuable_policy_id);

    prank(s, creator());
    s.ledger.remove_issuer(issuer(), c.owner_issuable_policy_id);

    assert_eq!(balance(s, recipient(), c.owner_issuable_policy_id), 1);
}

#[test]
fn test_owner_issue_batch_issues_every_wallet() {
    let c = setup();
    let s = c.s;
    let wallets = array![recipient(), other_recipient()].span();
    let expected_held_until = now() + 7 * DAY;

    let mut spy = spy_events();
    prank(s, creator());
    s.ledger.owner_issue_batch(wallets, c.owner_issuable_policy_id);
    spy
        .assert_emitted(
            @array![
                issued_by(
                    s, recipient(), c.owner_issuable_policy_id, creator(), expected_held_until,
                ),
                issued_by(
                    s,
                    other_recipient(),
                    c.owner_issuable_policy_id,
                    creator(),
                    expected_held_until,
                ),
            ],
        );

    assert_eq!(balance(s, recipient(), c.owner_issuable_policy_id), 1);
    assert_eq!(balance(s, other_recipient(), c.owner_issuable_policy_id), 1);
}

#[test]
fn test_issuer_can_issue_batch() {
    let c = setup();
    let s = c.s;
    add_issuer(c, issuer());
    let wallets = array![recipient(), other_recipient()].span();

    prank(s, issuer());
    s.ledger.owner_issue_batch(wallets, c.owner_issuable_policy_id);

    assert_eq!(balance(s, recipient(), c.owner_issuable_policy_id), 1);
    assert_eq!(balance(s, other_recipient(), c.owner_issuable_policy_id), 1);
}

#[test]
fn test_owner_issue_batch_reverts_entirely_on_a_banned_wallet() {
    let c = setup();
    let s = c.s;
    prank(s, creator());
    s.ledger.ban(other_recipient(), c.owner_issuable_policy_id);
    let wallets = array![recipient(), other_recipient()].span();

    prank(s, creator());
    assert_reverted_with(
        s.safe.owner_issue_batch(wallets, c.owner_issuable_policy_id), Errors::WALLET_BANNED,
    );

    assert_eq!(s.ledger.held_until(recipient(), c.owner_issuable_policy_id), 0);
}

#[test]
fn test_owner_issue_batch_reverts_entirely_on_a_zero_wallet() {
    let c = setup();
    let s = c.s;
    let wallets = array![recipient(), zero()].span();

    prank(s, creator());
    assert_reverted_with(
        s.safe.owner_issue_batch(wallets, c.owner_issuable_policy_id), Errors::ZERO_ADDRESS,
    );

    assert_eq!(s.ledger.held_until(recipient(), c.owner_issuable_policy_id), 0);
}

#[test]
fn test_others_cannot_owner_issue_batch() {
    let c = setup();
    prank(c.s, wallet());
    assert_reverted_with(
        c.s.safe.owner_issue_batch(array![recipient()].span(), c.owner_issuable_policy_id),
        Errors::NOT_OWNER_OR_ISSUER,
    );
}

#[test]
fn test_owner_issue_batch_reverts_on_proof_only_policy() {
    let c = setup();
    prank(c.s, creator());
    assert_reverted_with(
        c.s.safe.owner_issue_batch(array![recipient()].span(), c.proof_only_policy_id),
        Errors::NOT_ISSUABLE_BY_OWNER,
    );
}

#[test]
fn test_owner_issue_batch_reverts_when_paused() {
    let c = setup();
    prank(c.s, admin());
    c.s.ledger.pause();

    prank(c.s, creator());
    assert_reverted_with(
        c.s.safe.owner_issue_batch(array![recipient()].span(), c.owner_issuable_policy_id),
        Errors::PAUSED,
    );
}
