// SPDX-License-Identifier: Apache-2.0

use zkpassport_credentials::evaluator::{
    IPolicyEvaluatorDispatcher, IPolicyEvaluatorDispatcherTrait, IPolicyEvaluatorSafeDispatcher,
    IPolicyEvaluatorSafeDispatcherTrait,
};
use zkpassport_evaluator::requirements::{
    PolicyRequirements, age_commitment, decode, is_method_allowed,
};
use crate::helpers::{encode, our_requirements, setup};

#[feature("safe_dispatcher")]
fn validate_error(r: Span<felt252>) -> felt252 {
    let s = setup();
    let safe = IPolicyEvaluatorSafeDispatcher { contract_address: s.evaluator };
    match safe.validate_requirements(r) {
        Result::Ok(()) => 0,
        Result::Err(e) => *e.at(0),
    }
}

fn with(f: PolicyRequirements) -> felt252 {
    validate_error(encode(f))
}

#[test]
fn our_policy_is_valid() {
    let s = setup();
    IPolicyEvaluatorDispatcher { contract_address: s.evaluator }
        .validate_requirements(encode(our_requirements()));
    assert_eq!(IPolicyEvaluatorDispatcher { contract_address: s.evaluator }.schema_version(), 2,);
}

#[test]
fn round_trips() {
    assert_eq!(decode(encode(our_requirements())), our_requirements());
}

#[test]
fn trailing_felts_are_malformed() {
    let mut r: Array<felt252> = array![];
    r.append_span(encode(our_requirements()));
    r.append(0);
    assert_eq!(validate_error(r.span()), 'Malformed requirements');
    assert_eq!(validate_error(array![18].span()), 'Malformed requirements');
}

#[test]
fn age_must_be_below_100() {
    let mut r = our_requirements();
    r.min_age = 100;
    assert_eq!(with(r), 'Age must be below 100');
}

#[test]
fn modes_out_of_range() {
    let mut r = our_requirements();
    r.sanctions_mode = 3;
    assert_eq!(with(r), 'Invalid mode');
    let mut r = our_requirements();
    r.face_match_mode = 3;
    assert_eq!(with(r), 'Invalid mode');
}

#[test]
fn country_lists_are_checked() {
    let mut r = our_requirements();
    r.excluded_nationalities = array!['prk'];
    assert_eq!(with(r), 'Invalid country list');
    let mut r = our_requirements();
    r.excluded_nationalities = array!['PRK', 'CUB'];
    assert_eq!(with(r), 'Invalid country list');
    let mut r = our_requirements();
    r.excluded_nationalities = array!['CUBA'];
    assert_eq!(with(r), 'Invalid country list');
}

#[test]
fn unknown_method_is_invalid() {
    let mut r = our_requirements();
    r.allowed_verification_methods = array![300];
    assert_eq!(with(r), 'Invalid verification methods');
}

#[test]
fn checks_not_made_on_starknet_yet_are_refused() {
    let mut r = our_requirements();
    r.sanctions_mode = 1;
    assert_eq!(with(r), 'Requirement not supported');
    let mut r = our_requirements();
    r.face_match_mode = 2;
    assert_eq!(with(r), 'Requirement not supported');
    let mut r = our_requirements();
    r.included_nationalities = array!['AUS'];
    assert_eq!(with(r), 'Requirement not supported');
    let mut r = our_requirements();
    r.excluded_nationalities = array!['CUB', 'PRK'];
    assert_eq!(with(r), 'Requirement not supported');
    let mut r = our_requirements();
    r.allowed_verification_methods = array![2];
    assert_eq!(with(r), 'Requirement not supported');
    let mut r = our_requirements();
    r.allowed_verification_methods = array![201];
    assert_eq!(with(r), 'Requirement not supported');
}

#[test]
fn empty_method_list_means_tier_1() {
    let mut r = our_requirements();
    r.allowed_verification_methods = array![];
    assert_eq!(with(r), 0);
    assert!(is_method_allowed(100, array![].span()));
    assert!(!is_method_allowed(201, array![].span()));
    assert!(is_method_allowed(201, array![2].span()));
    assert!(is_method_allowed(101, array![1].span()));
    assert!(!is_method_allowed(101, array![100].span()));
}

#[test]
fn age_commitment_matches_the_circuit() {
    // compare_age's Poseidon2 commitment for "18 or over", as the fixtures carry it.
    assert_eq!(
        age_commitment(18), 0x2ccd6b1a6a0758a11ad3531939e69db3e11adbe90131cb38b69df90d55887d83,
    );
}
