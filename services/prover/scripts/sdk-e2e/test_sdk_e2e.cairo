// SPDX-License-Identifier: Apache-2.0

//! Run by `contracts.ts` in a scratch copy, on `proof_data` exactly as the prover returned it for
//! proofs made through zkPassport's SDK. Their mock passport's nullifier type is "not salted, mock".

use snforge_std::fs::{FileTrait, read_txt};
use snforge_std::{start_cheat_caller_address, stop_cheat_caller_address};
use zkpassport_credentials::interfaces::{
    IZKPassportCredentialsDispatcherTrait, IZKPassportCredentialsSafeDispatcherTrait,
};
use crate::helpers::{
    ACCOUNT_0, ACCOUNT_1, ONE_YEAR, Options, POLICY_ID, Setup, addr, calldata, create_policy,
    defaults, deploy, issue, our_requirements, proof_date, public_inputs,
};

fn wallet_a() -> Span<felt252> {
    read_txt(@FileTrait::new("tests/fixtures/sdk_wallet_a.txt")).span()
}

fn wallet_b() -> Span<felt252> {
    read_txt(@FileTrait::new("tests/fixtures/sdk_wallet_b.txt")).span()
}

fn setup(dev_mode: bool) -> Setup {
    let options = Options {
        domain: 'localhost', dev_mode, unique_identifier_type: 0, ..defaults(),
    };
    let s = deploy(options);
    assert_eq!(create_policy(s, 1, our_requirements()), POLICY_ID);
    s
}

#[feature("safe_dispatcher")]
fn refusal(s: Setup, data: Span<felt252>) -> felt252 {
    start_cheat_caller_address(s.ledger.contract_address, addr('relayer'));
    let r = s.safe.issue(POLICY_ID, data);
    stop_cheat_caller_address(s.ledger.contract_address);
    match r {
        Result::Ok(()) => 0,
        Result::Err(e) => *e.at(0),
    }
}

#[test]
fn proof_uses_the_roots_live_in_zkpassports_registry() {
    let mut data = read_txt(@FileTrait::new("tests/fixtures/sdk_roots.txt")).span();
    let (cert, circuit): (u256, u256) = Serde::deserialize(ref data).unwrap();
    let inputs = public_inputs(calldata('acct0'));
    assert_eq!(*inputs.at(0), cert);
    assert_eq!(*inputs.at(1), circuit);
}

#[test]
fn one_passport_credentials_one_wallet() {
    let s = setup(true);
    issue(s, POLICY_ID, wallet_a());
    assert_eq!(s.ledger.held_until(addr(ACCOUNT_0), POLICY_ID), proof_date() + 60 + ONE_YEAR);
    // The same passport, properly proven for a second wallet.
    assert_eq!(refusal(s, wallet_b()), 'SybilDetected');
    assert_eq!(s.ledger.held_until(addr(ACCOUNT_1), POLICY_ID), 0);
}

#[test]
fn second_wallets_proof_is_good_on_its_own() {
    let s = setup(true);
    // Wallet B's proof can be a few seconds newer than the block time `deploy` sets, never a minute.
    issue(s, POLICY_ID, wallet_b());
    assert!(s.ledger.held_until(addr(ACCOUNT_1), POLICY_ID) > 0);
}

#[test]
fn mock_passport_is_refused_outside_dev_mode() {
    let s = setup(false);
    assert_eq!(refusal(s, wallet_a()), 'Wrong nullifier type');
}
