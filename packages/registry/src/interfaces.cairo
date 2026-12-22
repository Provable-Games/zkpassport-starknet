// SPDX-License-Identifier: Apache-2.0
// Ported from ZKPassport's code (Copyright © 2026 ZKPassport, Apache-2.0) and changed for
// Starknet. See NOTICE.

use starknet::ContractAddress;
use crate::types::{HistoricalRoot, RootInput, RootValidationMode};

/// One registry of roots (certificate, circuit, sanctions, ...). Mirrors the EVM
/// `RegistryInstance` function for function; names are snake_case.
#[starknet::interface]
pub trait IRegistryInstance<TState> {
    // Reads (the EVM `IRegistryInstance` interface)
    fn latest_root(self: @TState) -> u256;
    fn historical_roots(self: @TState, root: u256) -> HistoricalRoot;
    fn root_count(self: @TState) -> u64;
    fn root_by_index(self: @TState, index: u64) -> u256;
    fn index_by_root(self: @TState, root: u256) -> u64;
    fn root_validation_mode(self: @TState) -> RootValidationMode;
    fn is_root_valid(self: @TState, root: u256, timestamp: u64) -> bool;
    fn is_root_valid_at_timestamp(self: @TState, root: u256, timestamp: u64) -> bool;
    fn is_root_revoked(self: @TState, root: u256) -> bool;

    // Other public state
    fn admin(self: @TState) -> ContractAddress;
    fn oracle(self: @TState) -> ContractAddress;
    fn guardian(self: @TState) -> ContractAddress;
    fn paused(self: @TState) -> bool;
    fn tree_height(self: @TState) -> u32;
    fn validity_window_secs(self: @TState) -> u64;
    fn config(self: @TState, key: u256) -> u256;

    // Oracle
    fn update_root_with_metadata(
        ref self: TState,
        new_root: u256,
        current_root: u256,
        timestamp: u64,
        leaves: u64,
        cid: u256,
        metadata1: u256,
        metadata2: u256,
        metadata3: u256,
    );
    fn update_root(
        ref self: TState,
        new_root: u256,
        current_root: u256,
        timestamp: u64,
        leaves: u64,
        cid: u256,
    );
    fn batch_update_roots(ref self: TState, roots: Span<RootInput>);

    // Admin or oracle
    fn set_revocation_status(ref self: TState, root: u256, revoked: bool);
    fn set_root_validation_mode(ref self: TState, new_mode: RootValidationMode);
    fn set_validity_window(ref self: TState, new_window_secs: u64);

    // Admin
    fn transfer_admin(ref self: TState, new_admin: ContractAddress);
    fn set_oracle(ref self: TState, new_oracle: ContractAddress);
    fn set_guardian(ref self: TState, new_guardian: ContractAddress);
    fn unpause(ref self: TState);

    // Admin or guardian
    fn pause(ref self: TState);
}

/// The entry point verifiers read: maps a registry id to its `RegistryInstance`.
/// Mirrors the EVM `RootRegistry`.
#[starknet::interface]
pub trait IRootRegistry<TState> {
    fn latest_root(self: @TState, registry_id: u256) -> u256;
    fn is_root_valid(self: @TState, registry_id: u256, root: u256, timestamp: u64) -> bool;
    fn registries(self: @TState, registry_id: u256) -> ContractAddress;
    fn registry_count(self: @TState) -> u64;
    fn admin(self: @TState) -> ContractAddress;
    fn guardian(self: @TState) -> ContractAddress;
    fn paused(self: @TState) -> bool;
    fn config(self: @TState, key: u256) -> u256;

    // Admin
    fn add_registry(ref self: TState, registry_id: u256, registry_address: ContractAddress);
    fn update_registry(ref self: TState, registry_id: u256, new_address: ContractAddress);
    fn remove_registry(ref self: TState, registry_id: u256);
    fn transfer_admin(ref self: TState, new_admin: ContractAddress);
    fn set_guardian(ref self: TState, new_guardian: ContractAddress);
    fn update_config(ref self: TState, key: u256, value: u256);
    fn unpause(ref self: TState);

    // Admin or guardian
    fn pause(ref self: TState);
}
