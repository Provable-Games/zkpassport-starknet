// SPDX-License-Identifier: Apache-2.0
// Ported from ZKPassport's code (Copyright © 2026 ZKPassport, Apache-2.0) and changed for
// Starknet. See NOTICE.

//! Stand-in for zkPassport's `PolicyEvaluatorV2` in the ported tests.
//!
//! The Solidity test base deploys the real `PolicyEvaluatorV2` on a `MockRootVerifier`, so most
//! ledger tests run through it. This mock keeps only what those ledger tests observe:
//!
//! - a requirements schema (`MockRequirements`, Cairo-serialized) that `validate_requirements`
//!   checks for well-formedness and a valid excluded-country list, like V2's decode and
//!   `_validateCountryList`;
//! - `evaluate`: root verifier validity, the domain/subscope check, the minimum-age predicate,
//!   and the bound wallet, custom data and nullifier as the result.
//!
//! It drops everything that belongs to the real evaluator (dev mode, freshness, chain binding,
//! nullifier type, verification methods, nationality inclusion, face match, sanctions). Those
//! tests are listed as skipped in `lib.cairo`; our own evaluator has to cover them.

use core::panic_with_felt252;
use snforge_std::{ContractClassTrait, DeclareResultTrait, declare};
use starknet::ContractAddress;

/// V2's `SanctionsMode`.
pub const SANCTIONS_NONE: u8 = 0;
pub const SANCTIONS_NORMAL: u8 = 1;
pub const SANCTIONS_STRICT: u8 = 2;

pub mod Errors {
    pub const MALFORMED_REQUIREMENTS: felt252 = 'PE: MalformedRequirements';
    pub const INVALID_COUNTRY_LIST: felt252 = 'PE: InvalidCountryList';
    pub const INVALID_PROOF: felt252 = 'PE: InvalidProof';
    pub const WRONG_SCOPE: felt252 = 'PE: WrongScope';
    pub const AGE_REQUIREMENT_NOT_MET: felt252 = 'PE: AgeRequirementNotMet';
}

/// The subset of V2's `PolicyRequirements` the ported tests use.
#[derive(Drop, Serde, Debug, PartialEq)]
pub struct MockRequirements {
    pub min_age: u8,
    pub sanctions_mode: u8,
    /// ISO 3166-1 alpha-3 codes as short strings ('PRK'), strictly ascending.
    pub excluded_nationalities: Array<felt252>,
}

/// `decodeRequirements`: panics on malformed input, trailing words or an out-of-range
/// sanctions mode (V2's enum decode reverts there).
pub fn decode_requirements(requirements: Span<felt252>) -> MockRequirements {
    let mut input = requirements;
    let decoded: MockRequirements = match Serde::deserialize(ref input) {
        Option::Some(decoded) => decoded,
        Option::None => panic_with_felt252(Errors::MALFORMED_REQUIREMENTS),
    };
    assert(input.is_empty(), Errors::MALFORMED_REQUIREMENTS);
    assert(decoded.sanctions_mode <= SANCTIONS_STRICT, Errors::MALFORMED_REQUIREMENTS);
    decoded
}

/// `_validateCountryList`: three uppercase letters each, strictly ascending.
fn validate_country_list(countries: Span<felt252>) {
    let mut previous: u256 = 0;
    for country in countries {
        let value: u256 = (*country).into();
        assert(value < 0x1000000, Errors::INVALID_COUNTRY_LIST);
        let mut rest = value;
        for _ in 0..3_u8 {
            let letter = rest % 0x100;
            assert(letter >= 'A' && letter <= 'Z', Errors::INVALID_COUNTRY_LIST);
            rest /= 0x100;
        }
        assert(value > previous, Errors::INVALID_COUNTRY_LIST);
        previous = value;
    }
}

pub fn encode_requirements(requirements: @MockRequirements) -> Span<felt252> {
    let mut out = array![];
    requirements.serialize(ref out);
    out.span()
}

pub fn deploy_mock_policy_evaluator(root_verifier: ContractAddress) -> ContractAddress {
    let class = declare("MockPolicyEvaluator").unwrap().contract_class();
    let (address, _) = class.deploy(@array![root_verifier.into()]).unwrap();
    address
}

#[starknet::contract]
pub mod MockPolicyEvaluator {
    use starknet::ContractAddress;
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};
    use zkpassport_credentials::evaluator::{IPolicyEvaluator, PolicyEvaluationResult};
    use crate::mock_root_verifier::{IMockRootVerifierDispatcher, IMockRootVerifierDispatcherTrait};
    use super::{Errors, decode_requirements, validate_country_list};

    #[storage]
    struct Storage {
        root_verifier: ContractAddress,
    }

    #[constructor]
    fn constructor(ref self: ContractState, root_verifier: ContractAddress) {
        self.root_verifier.write(root_verifier);
    }

    #[abi(embed_v0)]
    impl PolicyEvaluatorImpl of IPolicyEvaluator<ContractState> {
        fn validate_requirements(self: @ContractState, requirements: Span<felt252>) {
            let decoded = decode_requirements(requirements);
            validate_country_list(decoded.excluded_nationalities.span());
        }

        fn evaluate(
            self: @ContractState,
            domain: ByteArray,
            subscope: ByteArray,
            requirements: Span<felt252>,
            enforce_uniqueness: bool,
            proof_data: Span<felt252>,
        ) -> PolicyEvaluationResult {
            let r = decode_requirements(requirements);
            let verifier = IMockRootVerifierDispatcher {
                contract_address: self.root_verifier.read(),
            };
            let (valid, nullifier) = verifier.verify(proof_data);
            assert(valid, Errors::INVALID_PROOF);
            assert(verifier.verify_scopes(domain, subscope), Errors::WRONG_SCOPE);
            if r.min_age > 0 {
                assert(verifier.is_age_above_or_equal(r.min_age), Errors::AGE_REQUIREMENT_NOT_MET);
            }
            let (wallet, custom_data) = verifier.get_bound_data();
            PolicyEvaluationResult { wallet, nullifier, custom_data }
        }

        fn schema_version(self: @ContractState) -> u256 {
            2
        }
    }
}
