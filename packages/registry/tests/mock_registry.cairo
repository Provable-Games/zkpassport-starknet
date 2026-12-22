// SPDX-License-Identifier: Apache-2.0
// Ported from ZKPassport's code (Copyright © 2026 ZKPassport, Apache-2.0) and changed for
// Starknet. See NOTICE.

//! Port of registry-contracts/test/MockRegistry.sol: an `IRegistryInstance` whose
//! `is_root_valid` returns a flag set at deployment (and changeable by anyone).

use snforge_std::{ContractClassTrait, DeclareResultTrait, declare};
use starknet::ContractAddress;

#[starknet::interface]
pub trait IMockRegistry<TState> {
    fn set_should_return_valid(ref self: TState, should_return_valid: bool);
}

pub fn deploy_mock_registry(should_return_valid: bool) -> ContractAddress {
    let class = declare("MockRegistry").unwrap().contract_class();
    let mut calldata = array![];
    should_return_valid.serialize(ref calldata);
    let (address, _) = class.deploy(@calldata).unwrap();
    address
}

#[starknet::contract]
pub mod MockRegistry {
    use starknet::ContractAddress;
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};
    use zkpassport_registry::interfaces::IRegistryInstance;
    use zkpassport_registry::types::{HistoricalRoot, RootInput, RootValidationMode};
    use crate::helpers::TEST_ROOT;

    #[storage]
    struct Storage {
        should_return_valid: bool,
    }

    #[constructor]
    fn constructor(ref self: ContractState, should_return_valid: bool) {
        self.should_return_valid.write(should_return_valid);
    }

    #[abi(embed_v0)]
    impl MockRegistryImpl of super::IMockRegistry<ContractState> {
        fn set_should_return_valid(ref self: ContractState, should_return_valid: bool) {
            self.should_return_valid.write(should_return_valid);
        }
    }

    // Same answers as the Solidity mock for the read functions; the writes are never called.
    #[abi(embed_v0)]
    impl RegistryInstanceImpl of IRegistryInstance<ContractState> {
        fn latest_root(self: @ContractState) -> u256 {
            TEST_ROOT
        }
        fn historical_roots(self: @ContractState, root: u256) -> HistoricalRoot {
            HistoricalRoot {
                valid_from: 0,
                valid_to: 0,
                revoked: false,
                leaves: 0,
                cid: TEST_ROOT,
                metadata1: 0,
                metadata2: 0,
                metadata3: 0,
            }
        }
        fn root_count(self: @ContractState) -> u64 {
            1
        }
        fn root_by_index(self: @ContractState, index: u64) -> u256 {
            TEST_ROOT
        }
        fn index_by_root(self: @ContractState, root: u256) -> u64 {
            0
        }
        fn root_validation_mode(self: @ContractState) -> RootValidationMode {
            RootValidationMode::LatestOnly
        }
        fn is_root_valid(self: @ContractState, root: u256, timestamp: u64) -> bool {
            self.should_return_valid.read()
        }
        fn is_root_valid_at_timestamp(self: @ContractState, root: u256, timestamp: u64) -> bool {
            self.should_return_valid.read()
        }
        fn is_root_revoked(self: @ContractState, root: u256) -> bool {
            false
        }
        fn admin(self: @ContractState) -> ContractAddress {
            0.try_into().unwrap()
        }
        fn oracle(self: @ContractState) -> ContractAddress {
            0.try_into().unwrap()
        }
        fn guardian(self: @ContractState) -> ContractAddress {
            0.try_into().unwrap()
        }
        fn paused(self: @ContractState) -> bool {
            false
        }
        fn tree_height(self: @ContractState) -> u32 {
            0
        }
        fn validity_window_secs(self: @ContractState) -> u64 {
            0
        }
        fn config(self: @ContractState, key: u256) -> u256 {
            0
        }
        fn update_root_with_metadata(
            ref self: ContractState,
            new_root: u256,
            current_root: u256,
            timestamp: u64,
            leaves: u64,
            cid: u256,
            metadata1: u256,
            metadata2: u256,
            metadata3: u256,
        ) {
            panic!("not mocked");
        }
        fn update_root(
            ref self: ContractState,
            new_root: u256,
            current_root: u256,
            timestamp: u64,
            leaves: u64,
            cid: u256,
        ) {
            panic!("not mocked");
        }
        fn batch_update_roots(ref self: ContractState, roots: Span<RootInput>) {
            panic!("not mocked");
        }
        fn set_revocation_status(ref self: ContractState, root: u256, revoked: bool) {
            panic!("not mocked");
        }
        fn set_root_validation_mode(ref self: ContractState, new_mode: RootValidationMode) {
            panic!("not mocked");
        }
        fn set_validity_window(ref self: ContractState, new_window_secs: u64) {
            panic!("not mocked");
        }
        fn transfer_admin(ref self: ContractState, new_admin: ContractAddress) {
            panic!("not mocked");
        }
        fn set_oracle(ref self: ContractState, new_oracle: ContractAddress) {
            panic!("not mocked");
        }
        fn set_guardian(ref self: ContractState, new_guardian: ContractAddress) {
            panic!("not mocked");
        }
        fn unpause(ref self: ContractState) {
            panic!("not mocked");
        }
        fn pause(ref self: ContractState) {
            panic!("not mocked");
        }
    }
}
