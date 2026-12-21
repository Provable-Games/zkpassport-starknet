// SPDX-License-Identifier: Apache-2.0
// Ported from ZKPassport's code (Copyright © 2026 ZKPassport, Apache-2.0) and changed for
// Starknet. See NOTICE.

//! Port of onchain-credentials/contracts/test/mocks/MockVerifier.sol (`MockRootVerifier` and
//! `MockVerifierHelper`), merged into one contract and cut down to the knobs the ported ledger
//! tests use: proof validity, nullifier, bound wallet and custom data, the age predicate and the
//! scope check.
//!
//! Dropped with the tests that need them (see the skipped list in `lib.cairo`): chain id in the
//! bound data, proof timestamp, nullifier type, verification method, nationality, face match
//! and sanctions predicates.

use snforge_std::{ContractClassTrait, DeclareResultTrait, declare};
use starknet::ContractAddress;

#[starknet::interface]
pub trait IMockRootVerifier<TState> {
    // MockRootVerifier
    fn set_valid(ref self: TState, value: bool);
    fn set_nullifier(ref self: TState, value: u256);
    fn valid(self: @TState) -> bool;
    fn nullifier(self: @TState) -> u256;
    fn verify(self: @TState, proof_data: Span<felt252>) -> (bool, u256);

    // MockVerifierHelper
    fn set_bound_data(ref self: TState, sender_address: ContractAddress, custom_data: ByteArray);
    fn set_age_ok(ref self: TState, value: bool);
    fn set_scopes_ok(ref self: TState, value: bool);
    fn set_expected_scopes(ref self: TState, scope: ByteArray, subscope: ByteArray);
    fn get_bound_data(self: @TState) -> (ContractAddress, ByteArray);
    fn is_age_above_or_equal(self: @TState, min_age: u8) -> bool;
    fn verify_scopes(self: @TState, scope: ByteArray, subscope: ByteArray) -> bool;
}

pub fn deploy_mock_root_verifier() -> IMockRootVerifierDispatcher {
    let class = declare("MockRootVerifier").unwrap().contract_class();
    let (address, _) = class.deploy(@array![]).unwrap();
    IMockRootVerifierDispatcher { contract_address: address }
}

#[starknet::contract]
pub mod MockRootVerifier {
    use starknet::ContractAddress;
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};

    #[storage]
    struct Storage {
        valid: bool,
        nullifier: u256,
        bound_wallet: ContractAddress,
        bound_custom_data: ByteArray,
        age_ok: bool,
        scopes_ok: bool,
        check_scopes: bool,
        expected_scope: ByteArray,
        expected_subscope: ByteArray,
    }

    #[constructor]
    fn constructor(ref self: ContractState) {
        // Solidity defaults: valid = true, nullifier = 0xA11CE, every predicate passes.
        self.valid.write(true);
        self.nullifier.write(0xA11CE);
        self.age_ok.write(true);
        self.scopes_ok.write(true);
    }

    #[abi(embed_v0)]
    impl MockRootVerifierImpl of super::IMockRootVerifier<ContractState> {
        fn set_valid(ref self: ContractState, value: bool) {
            self.valid.write(value);
        }

        fn set_nullifier(ref self: ContractState, value: u256) {
            self.nullifier.write(value);
        }

        fn valid(self: @ContractState) -> bool {
            self.valid.read()
        }

        fn nullifier(self: @ContractState) -> u256 {
            self.nullifier.read()
        }

        fn verify(self: @ContractState, proof_data: Span<felt252>) -> (bool, u256) {
            (self.valid.read(), self.nullifier.read())
        }

        fn set_bound_data(
            ref self: ContractState, sender_address: ContractAddress, custom_data: ByteArray,
        ) {
            self.bound_wallet.write(sender_address);
            self.bound_custom_data.write(custom_data);
        }

        fn set_age_ok(ref self: ContractState, value: bool) {
            self.age_ok.write(value);
        }

        fn set_scopes_ok(ref self: ContractState, value: bool) {
            self.scopes_ok.write(value);
        }

        fn set_expected_scopes(ref self: ContractState, scope: ByteArray, subscope: ByteArray) {
            self.expected_scope.write(scope);
            self.expected_subscope.write(subscope);
            self.check_scopes.write(true);
        }

        fn get_bound_data(self: @ContractState) -> (ContractAddress, ByteArray) {
            (self.bound_wallet.read(), self.bound_custom_data.read())
        }

        fn is_age_above_or_equal(self: @ContractState, min_age: u8) -> bool {
            self.age_ok.read()
        }

        fn verify_scopes(self: @ContractState, scope: ByteArray, subscope: ByteArray) -> bool {
            if !self.scopes_ok.read() {
                return false;
            }
            if self.check_scopes.read() {
                return scope == self.expected_scope.read()
                    && subscope == self.expected_subscope.read();
            }
            true
        }
    }
}
