// SPDX-License-Identifier: Apache-2.0
// Ported from ZKPassport's code (Copyright © 2026 ZKPassport, Apache-2.0) and changed for
// Starknet. See NOTICE.

//! Gas benchmarks for `issue`. snforge reports totals per test, so compare a probe with its
//! `probe_setup_*` baseline to get the cost of the step.
//!
//! The evaluator is `MockResultEvaluator` (returns a stored result), so the numbers are the
//! ledger's own cost plus one cheap evaluator call. `probe_*_policy_evaluator` repeat the first
//! issue through the V2 stand-in for reference.

use starknet::ContractAddress;
use zkpassport_credentials::interfaces::IZKPassportCredentialsDispatcherTrait;
use crate::helpers::{
    DAY, Setup, admin, create_default_policy, create_policy_as, creator, default_requirements,
    deploy_with_mocks, issue, prank, wallet,
};
use crate::mock_result_evaluator::{
    IMockResultEvaluatorDispatcher, IMockResultEvaluatorDispatcherTrait,
    deploy_mock_result_evaluator,
};

#[derive(Drop, Copy)]
struct Bench {
    s: Setup,
    evaluator: IMockResultEvaluatorDispatcher,
    policy_id: u256,
}

fn bench(enforce_uniqueness: bool) -> Bench {
    let s = deploy_with_mocks();
    let evaluator = deploy_mock_result_evaluator();
    prank(s, admin());
    s.ledger.set_policy_evaluator(evaluator.contract_address);
    let policy_id = create_policy_as(
        s,
        creator(),
        1,
        default_requirements(),
        30 * DAY,
        "https://policy.example/1",
        enforce_uniqueness,
        false,
        false,
        false,
    );
    evaluator.set_result(wallet(), 0xA11CE, "");
    Bench { s, evaluator, policy_id }
}

fn wallet_n(i: u32) -> ContractAddress {
    let felt: felt252 = 'bench wallet' + i.into();
    felt.try_into().unwrap()
}

/// Points the evaluator at wallet `i` (with its own nullifier) and issues to it.
fn issue_to(b: Bench, i: u32) {
    b.evaluator.set_result(wallet_n(i), 0x1000 + i.into(), "");
    issue(b.s, b.policy_id);
}

fn set_result_only(b: Bench, i: u32) {
    b.evaluator.set_result(wallet_n(i), 0x1000 + i.into(), "");
}

// --- single issue ----------------------------------------------------------------------------

#[test]
fn probe_setup_only() {
    let _b = bench(false);
}

#[test]
fn probe_issue_first() {
    let b = bench(false);
    issue(b.s, b.policy_id);
}

#[test]
fn probe_issue_first_and_renew() {
    let b = bench(false);
    issue(b.s, b.policy_id);
    issue(b.s, b.policy_id);
}

#[test]
fn probe_setup_unique() {
    let _b = bench(true);
}

#[test]
fn probe_issue_first_unique() {
    let b = bench(true);
    issue(b.s, b.policy_id);
}

#[test]
fn probe_issue_first_and_renew_unique() {
    let b = bench(true);
    issue(b.s, b.policy_id);
    issue(b.s, b.policy_id);
}

// --- scaling: N first issues to distinct wallets ---------------------------------------------

#[test]
fn probe_set_result_x10() {
    let b = bench(true);
    for i in 0..10_u32 {
        set_result_only(b, i);
    }
}

#[test]
fn probe_issue_x10() {
    let b = bench(true);
    for i in 0..10_u32 {
        issue_to(b, i);
    }
}

#[test]
fn probe_set_result_x50() {
    let b = bench(true);
    for i in 0..50_u32 {
        set_result_only(b, i);
    }
}

#[test]
fn probe_issue_x50() {
    let b = bench(true);
    for i in 0..50_u32 {
        issue_to(b, i);
    }
}

// --- scaling: one issue with many other policies on the ledger -------------------------------

fn create_policies(s: Setup, count: u32) {
    for i in 0..count {
        create_policy_as(
            s,
            creator(),
            1000 + i.into(),
            default_requirements(),
            DAY,
            "x",
            true,
            false,
            false,
            false,
        );
    }
}

#[test]
fn probe_setup_with_50_policies() {
    let b = bench(true);
    create_policies(b.s, 50);
}

#[test]
fn probe_issue_with_50_policies() {
    let b = bench(true);
    create_policies(b.s, 50);
    issue(b.s, b.policy_id);
}

// --- reference: the V2 stand-in evaluator (4 calls into the mock root verifier) ---------------

#[test]
fn probe_setup_policy_evaluator() {
    let s = deploy_with_mocks();
    let _policy_id = create_default_policy(s);
}

#[test]
fn probe_issue_first_policy_evaluator() {
    let s = deploy_with_mocks();
    let policy_id = create_default_policy(s);
    issue(s, policy_id);
}
