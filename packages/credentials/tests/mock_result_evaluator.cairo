// SPDX-License-Identifier: Apache-2.0
// Ported from ZKPassport's code (Copyright © 2026 ZKPassport, Apache-2.0) and changed for
// Starknet. See NOTICE.

//! Port of onchain-credentials/contracts/test/mocks/MockResultEvaluator.sol: an evaluator that
//! ignores the proof and returns a preconfigured result, used to test that the ledger enforces
//! its own invariants against any evaluator's result.

use snforge_std::{ContractClassTrait, DeclareResultTrait, declare};
use starknet::ContractAddress;

#[starknet::interface]
pub trait IMockResultEvaluator<TState> {
    fn set_result(
        ref self: TState, wallet: ContractAddress, nullifier: u256, custom_data: ByteArray,
    );
}

pub fn deploy_mock_result_evaluator() -> IMockResultEvaluatorDispatcher {
    let class = declare("MockResultEvaluator").unwrap().contract_class();
    let (address, _) = class.deploy(@array![]).unwrap();
    IMockResultEvaluatorDispatcher { contract_address: address }
}

#[starknet::contract]
pub mod MockResultEvaluator {
    use core::num::traits::Bounded;
    use starknet::ContractAddress;
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};
    use zkpassport_credentials::evaluator::{IPolicyEvaluator, PolicyEvaluationResult};

    #[storage]
    struct Storage {
        wallet: ContractAddress,
        nullifier: u256,
        custom_data: ByteArray,
    }

    #[abi(embed_v0)]
    impl MockResultEvaluatorImpl of super::IMockResultEvaluator<ContractState> {
        fn set_result(
            ref self: ContractState,
            wallet: ContractAddress,
            nullifier: u256,
            custom_data: ByteArray,
        ) {
            self.wallet.write(wallet);
            self.nullifier.write(nullifier);
            self.custom_data.write(custom_data);
        }
    }

    #[abi(embed_v0)]
    impl PolicyEvaluatorImpl of IPolicyEvaluator<ContractState> {
        fn validate_requirements(self: @ContractState, requirements: Span<felt252>) {}

        fn evaluate(
            self: @ContractState,
            domain: ByteArray,
            subscope: ByteArray,
            requirements: Span<felt252>,
            enforce_uniqueness: bool,
            proof_data: Span<felt252>,
        ) -> PolicyEvaluationResult {
            PolicyEvaluationResult {
                wallet: self.wallet.read(),
                nullifier: self.nullifier.read(),
                custom_data: self.custom_data.read(),
            }
        }

        fn schema_version(self: @ContractState) -> u256 {
            Bounded::MAX
        }
    }
}
