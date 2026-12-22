// SPDX-License-Identifier: Apache-2.0

//! Gas benchmarks: compare a probe with `probe_setup_only` / `probe_setup_with_len` to get the
//! cost of one step (snforge reports totals per test).

use zkpassport_registry::interfaces::IRootRegistryDispatcherTrait;
use zkpassport_validator::interfaces::{
    IPersonhoodValidatorDispatcherTrait, IUltraKeccakZKHonkVerifierDispatcher,
    IUltraKeccakZKHonkVerifierDispatcherTrait,
};
use crate::helpers::{ACCOUNT_0, calldata, register_as, setup};

#[test]
fn probe_setup_only() {
    let _s = setup();
    let _c = calldata(0);
}

#[test]
fn probe_register() {
    let s = setup();
    register_as(s, ACCOUNT_0, calldata(0));
}

#[test]
fn probe_direct_verify() {
    let s = setup();
    let v = IUltraKeccakZKHonkVerifierDispatcher { contract_address: s.validator.verifier(5) };
    v.verify_ultra_keccak_zk_honk_proof(calldata(0)).unwrap();
}

#[test]
fn probe_bind_only() {
    let s = setup();
    s.validator.expected_bind_commitment(starknet::get_contract_address());
}

#[test]
fn probe_setup_with_len() {
    let _s = setup();
    let _c = crate::helpers::with_len(calldata(0));
}

#[test]
fn probe_root_checks() {
    let s = setup();
    let pis = crate::helpers::public_inputs(calldata(0));
    let d = crate::helpers::proof_date();
    assert!(s.root_registry.is_root_valid(1, *pis.at(0), d));
    assert!(s.root_registry.is_root_valid(2, *pis.at(1), d));
}

#[test]
fn probe_public_inputs_only() {
    let _s = setup();
    let _p = crate::helpers::public_inputs(calldata(0));
}

#[test]
fn probe_bind_real() {
    let s = setup();
    s.validator.expected_bind_commitment(crate::helpers::addr(ACCOUNT_0));
}
