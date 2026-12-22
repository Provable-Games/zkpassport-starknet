// SPDX-License-Identifier: Apache-2.0

use zkpassport_credentials::evaluator::{
    IPolicyEvaluatorDispatcher, IPolicyEvaluatorDispatcherTrait,
};
use zkpassport_credentials::logic::policy_scope;
use crate::helpers::{POLICY_ID, issue, proof_data, setup};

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
