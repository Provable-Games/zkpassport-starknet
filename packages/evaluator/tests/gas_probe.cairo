// SPDX-License-Identifier: Apache-2.0

//! Gas benchmarks. snforge reports totals per test, so subtract a baseline to get one step:
//! `probe_setup_only` from `probe_issue` and `probe_evaluate_direct`, `probe_public_inputs_only`
//! from `probe_direct_verify` and `probe_root_checks`, `probe_deploy_only` from `probe_bind`.

use zkpassport_credentials::evaluator::{
    IPolicyEvaluatorDispatcher, IPolicyEvaluatorDispatcherTrait,
};
use zkpassport_credentials::logic::policy_scope;
use zkpassport_evaluator::evaluator::PolicyEvaluator::IPolicyEvaluatorAdminDispatcherTrait;
use zkpassport_poseidon2::bind::{bind_commitment, format_starknet_bound_data};
use zkpassport_registry::interfaces::IRootRegistryDispatcherTrait;
use zkpassport_verifier_outer5::honk_verifier::{
    IUltraKeccakZKHonkVerifierDispatcher, IUltraKeccakZKHonkVerifierDispatcherTrait,
};
use crate::helpers::{ACCOUNT_0, POLICY_ID, calldata, issue, proof_data, public_inputs, setup};

#[test]
fn probe_setup_only() {
    let _s = setup();
    let _d = proof_data('acct0');
}

#[test]
fn probe_issue() {
    let s = setup();
    issue(s, POLICY_ID, proof_data('acct0'));
}

#[test]
fn probe_evaluate_direct() {
    let s = setup();
    IPolicyEvaluatorDispatcher { contract_address: s.evaluator }
        .evaluate(
            "zkpassport.id",
            policy_scope(POLICY_ID),
            crate::helpers::encode(crate::helpers::our_requirements()),
            true,
            proof_data('acct0'),
        );
}

#[test]
fn probe_direct_verify() {
    let s = setup();
    let v = IUltraKeccakZKHonkVerifierDispatcher { contract_address: s.admin.verifier(5) };
    v.verify_ultra_keccak_zk_honk_proof(calldata('acct0')).unwrap();
}

#[test]
fn probe_deploy_only() {
    let _s = setup();
}

#[test]
fn probe_public_inputs_only() {
    let _s = setup();
    let _p = public_inputs(calldata('acct0'));
}

#[test]
fn probe_root_checks() {
    let s = setup();
    let pis = public_inputs(calldata('acct0'));
    let date: u64 = (*pis.at(2)).try_into().unwrap();
    assert!(s.root_registry.is_root_valid(1, *pis.at(0), date));
    assert!(s.root_registry.is_root_valid(2, *pis.at(1), date));
}

#[test]
fn probe_bind() {
    let _s = setup();
    bind_commitment(format_starknet_bound_data(ACCOUNT_0, 'SN_SEPOLIA', @"").span());
}
