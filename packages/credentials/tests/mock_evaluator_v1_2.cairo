// SPDX-License-Identifier: Apache-2.0
// Ported from ZKPassport's code (Copyright © 2026 ZKPassport, Apache-2.0) and changed for
// Starknet. See NOTICE.

//! Port of onchain-credentials/contracts/test/mocks/MockEvaluatorV1_2.sol: a schema-1 evaluator
//! with a deliberately different requirements layout (one Serde-encoded u256 `min_age`, the
//! Cairo form of `abi.encode(uint256 minAge)`) and its own root verifier. Used to test that
//! policies are judged under the evaluator they were created with, across an evaluator swap.

use core::panic_with_felt252;
use snforge_std::{ContractClassTrait, DeclareResultTrait, declare};
use starknet::ContractAddress;

pub mod Errors {
    pub const INVALID_REQUIREMENTS: felt252 = 'V1_2: InvalidRequirements';
    pub const INVALID_PROOF: felt252 = 'V1_2: InvalidProof';
    pub const AGE_NOT_MET: felt252 = 'V1_2: AgeNotMet';
    /// `abi.decode` reverts with no data in Solidity.
    pub const MALFORMED_REQUIREMENTS: felt252 = 'V1_2: MalformedRequirements';
}

pub fn v1_2_requirements(min_age: u256) -> Span<felt252> {
    let mut out = array![];
    min_age.serialize(ref out);
    out.span()
}

fn decode_min_age(requirements: Span<felt252>) -> u256 {
    let mut input = requirements;
    match Serde::<u256>::deserialize(ref input) {
        Option::Some(min_age) => min_age,
        Option::None => panic_with_felt252(Errors::MALFORMED_REQUIREMENTS),
    }
}

#[starknet::interface]
pub trait IMockEvaluatorV1_2<TState> {
    fn root_verifier(self: @TState) -> ContractAddress;
}

pub fn deploy_mock_evaluator_v1_2(root_verifier: ContractAddress) -> ContractAddress {
    let class = declare("MockEvaluatorV1_2").unwrap().contract_class();
    let (address, _) = class.deploy(@array![root_verifier.into()]).unwrap();
    address
}

#[starknet::contract]
pub mod MockEvaluatorV1_2 {
    use starknet::ContractAddress;
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};
    use zkpassport_credentials::evaluator::{IPolicyEvaluator, PolicyEvaluationResult};
    use crate::mock_root_verifier::{IMockRootVerifierDispatcher, IMockRootVerifierDispatcherTrait};
    use super::{Errors, decode_min_age};

    #[storage]
    struct Storage {
        root_verifier: ContractAddress,
    }

    #[constructor]
    fn constructor(ref self: ContractState, root_verifier: ContractAddress) {
        self.root_verifier.write(root_verifier);
    }

    #[abi(embed_v0)]
    impl MockEvaluatorV1_2Impl of super::IMockEvaluatorV1_2<ContractState> {
        fn root_verifier(self: @ContractState) -> ContractAddress {
            self.root_verifier.read()
        }
    }

    #[abi(embed_v0)]
    impl PolicyEvaluatorImpl of IPolicyEvaluator<ContractState> {
        fn validate_requirements(self: @ContractState, requirements: Span<felt252>) {
            assert(decode_min_age(requirements) <= 150, Errors::INVALID_REQUIREMENTS);
        }

        fn evaluate(
            self: @ContractState,
            domain: ByteArray,
            subscope: ByteArray,
            requirements: Span<felt252>,
            enforce_uniqueness: bool,
            proof_data: Span<felt252>,
        ) -> PolicyEvaluationResult {
            let verifier = IMockRootVerifierDispatcher {
                contract_address: self.root_verifier.read(),
            };
            let (valid, nullifier) = verifier.verify(proof_data);
            assert(valid, Errors::INVALID_PROOF);

            let min_age = decode_min_age(requirements);
            if min_age > 0 {
                // uint8(minAge) in Solidity; validation keeps it <= 150.
                let min_age: u8 = (min_age % 0x100).try_into().unwrap();
                assert(verifier.is_age_above_or_equal(min_age), Errors::AGE_NOT_MET);
            }

            let (wallet, custom_data) = verifier.get_bound_data();
            PolicyEvaluationResult { wallet, nullifier, custom_data }
        }

        fn schema_version(self: @ContractState) -> u256 {
            1
        }
    }
}
