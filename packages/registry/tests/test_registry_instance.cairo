// SPDX-License-Identifier: Apache-2.0
// Ported from ZKPassport's code (Copyright © 2026 ZKPassport, Apache-2.0) and changed for
// Starknet. See NOTICE.

//! Port of registry-contracts/test/RegistryInstance.t.sol (54 tests, same order and names in
//! snake_case), followed by tests the Solidity suite does not have: `batch_update_roots` and the
//! two intentional differences from the EVM contract.
//!
//! Mapping: `vm.prank(x)` -> start/stop_cheat_caller_address around the one call;
//! `vm.expectRevert("msg")` -> safe dispatcher + `assert_reverted_with(.., Errors::X)`;
//! `vm.expectEmit` -> `spy_events` + `assert_emitted`; `vm.warp(t)` -> `now = t`.

use snforge_std::{
    EventSpyAssertionsTrait, EventSpyTrait, EventsFilterTrait, spy_events,
    start_cheat_caller_address, stop_cheat_caller_address,
};
use starknet::ContractAddress;
use zkpassport_registry::interfaces::{
    IRegistryInstanceDispatcherTrait, IRegistryInstanceSafeDispatcherTrait,
    IRootRegistryDispatcherTrait,
};
use zkpassport_registry::registry_instance::RegistryInstance;
use zkpassport_registry::registry_instance::RegistryInstance::Errors;
use zkpassport_registry::types::{HistoricalRoot, RootInput, RootValidationMode};
use crate::helpers::{
    DEFAULT_TREE_HEIGHT, DEFAULT_VALIDITY_WINDOW, Instance, START_TIMESTAMP, TEST_IPFS_CID_1,
    TEST_IPFS_CID_2, TEST_IPFS_CID_3, TEST_METADATA_1, TEST_METADATA_2, TEST_METADATA_3,
    TEST_ROOT_1, TEST_ROOT_2, TEST_ROOT_3, addr, assert_reverted_with, default_validation_mode,
    deploy_instance, deploy_root_registry, instance_at, try_deploy_instance, zero_address,
};

// Same actors as the Solidity test: address(1) .. address(6)
fn ADMIN() -> ContractAddress {
    addr(1)
}
fn USER() -> ContractAddress {
    addr(2)
}
fn ORACLE() -> ContractAddress {
    addr(3)
}
fn NEW_ORACLE() -> ContractAddress {
    addr(4)
}
fn GUARDIAN() -> ContractAddress {
    addr(5)
}
fn NEW_GUARDIAN() -> ContractAddress {
    addr(6)
}

/// `setUp()`
fn setup() -> Instance {
    deploy_instance(
        ADMIN(),
        ORACLE(),
        GUARDIAN(),
        DEFAULT_TREE_HEIGHT,
        default_validation_mode(),
        DEFAULT_VALIDITY_WINDOW,
    )
}

fn prank(r: Instance, caller: ContractAddress) {
    start_cheat_caller_address(r.address, caller);
}

fn unprank(r: Instance) {
    stop_cheat_caller_address(r.address);
}

/// `vm.prank(oracle); registry.updateRoot(...)`
fn oracle_update_root(
    r: Instance, new_root: u256, current_root: u256, timestamp: u64, leaves: u64, cid: u256,
) {
    prank(r, ORACLE());
    r.registry.update_root(new_root, current_root, timestamp, leaves, cid);
    unprank(r);
}

/// `vm.prank(caller); registry.setRevocationStatus(root, revoked)`
fn set_revocation_as(r: Instance, caller: ContractAddress, root: u256, revoked: bool) {
    prank(r, caller);
    r.registry.set_revocation_status(root, revoked);
    unprank(r);
}

/// `vm.prank(caller); registry.setRootValidationMode(mode)`
fn set_mode_as(r: Instance, caller: ContractAddress, mode: RootValidationMode) {
    prank(r, caller);
    r.registry.set_root_validation_mode(mode);
    unprank(r);
}

fn pause_as(r: Instance, caller: ContractAddress) {
    prank(r, caller);
    r.registry.pause();
    unprank(r);
}

fn unpause_as(r: Instance, caller: ContractAddress) {
    prank(r, caller);
    r.registry.unpause();
    unprank(r);
}

/// Sets three roots at `START_TIMESTAMP`, +100 and +200 (the common Solidity preamble).
/// Returns the final timestamp.
fn set_three_roots(r: Instance) -> u64 {
    let mut now = START_TIMESTAMP;
    oracle_update_root(r, TEST_ROOT_1, 0, now, 100, TEST_IPFS_CID_1);
    now += 100;
    oracle_update_root(r, TEST_ROOT_2, TEST_ROOT_1, now, 200, TEST_IPFS_CID_2);
    now += 100;
    oracle_update_root(r, TEST_ROOT_3, TEST_ROOT_2, now, 300, TEST_IPFS_CID_3);
    now
}

// =============================================================================================
// Ported from RegistryInstance.t.sol
// =============================================================================================

#[test]
fn test_deployment_event() {
    let mut spy = spy_events();
    let address = try_deploy_instance(
        ADMIN(),
        ORACLE(),
        GUARDIAN(),
        DEFAULT_TREE_HEIGHT,
        default_validation_mode(),
        DEFAULT_VALIDITY_WINDOW,
    )
        .unwrap();
    spy
        .assert_emitted(
            @array![
                (
                    address,
                    RegistryInstance::Event::RegistryDeployed(
                        RegistryInstance::RegistryDeployed {
                            admin: ADMIN(),
                            oracle: ORACLE(),
                            guardian: GUARDIAN(),
                            tree_height: DEFAULT_TREE_HEIGHT,
                            root_validation_mode: default_validation_mode(),
                            validity_window_secs: DEFAULT_VALIDITY_WINDOW,
                        },
                    ),
                ),
            ],
        );
}

#[test]
fn test_constructor_sets_guardian() {
    let r = setup();
    assert_eq!(r.registry.guardian(), GUARDIAN());
}

#[test]
fn test_constructor_sets_oracle() {
    let r = setup();
    assert_eq!(r.registry.oracle(), ORACLE());
}

#[test]
fn test_cannot_deploy_with_zero_admin() {
    let result = try_deploy_instance(
        zero_address(),
        ORACLE(),
        GUARDIAN(),
        DEFAULT_TREE_HEIGHT,
        default_validation_mode(),
        DEFAULT_VALIDITY_WINDOW,
    );
    assert_reverted_with(result, Errors::ADMIN_ZERO);
}

#[test]
fn test_cannot_deploy_with_zero_oracle() {
    let result = try_deploy_instance(
        ADMIN(),
        zero_address(),
        GUARDIAN(),
        DEFAULT_TREE_HEIGHT,
        default_validation_mode(),
        DEFAULT_VALIDITY_WINDOW,
    );
    assert_reverted_with(result, Errors::ORACLE_ZERO);
}

#[test]
fn test_can_deploy_with_zero_guardian() {
    let r = deploy_instance(
        ADMIN(),
        ORACLE(),
        zero_address(),
        DEFAULT_TREE_HEIGHT,
        default_validation_mode(),
        DEFAULT_VALIDITY_WINDOW,
    );
    assert_eq!(r.registry.guardian(), zero_address());
}

#[test]
fn test_update_root() {
    let r = setup();
    let mut now = START_TIMESTAMP;

    // Set initial root
    oracle_update_root(r, TEST_ROOT_1, 0, now, 100, TEST_IPFS_CID_1);
    assert_eq!(r.registry.latest_root(), TEST_ROOT_1);
    assert_eq!(r.registry.root_count(), 1);
    assert_eq!(r.registry.root_by_index(1), TEST_ROOT_1);
    assert_eq!(r.registry.index_by_root(TEST_ROOT_1), 1);

    // Check historical root data
    let data = r.registry.historical_roots(TEST_ROOT_1);
    assert_eq!(data.valid_from, now);
    assert_eq!(data.valid_to, 0); // Special case for latest root
    assert!(!data.revoked);
    assert_eq!(data.cid, TEST_IPFS_CID_1);
    assert_eq!(data.leaves, 100);
    assert_eq!(data.metadata1, 0);
    assert_eq!(data.metadata2, 0);
    assert_eq!(data.metadata3, 0);

    // Update to a new root
    let timestamp1 = now;
    now = timestamp1 + 100;
    oracle_update_root(r, TEST_ROOT_2, TEST_ROOT_1, now, 200, TEST_IPFS_CID_2);
    assert_eq!(r.registry.latest_root(), TEST_ROOT_2);
    assert_eq!(r.registry.root_count(), 2);
    assert_eq!(r.registry.root_by_index(2), TEST_ROOT_2);
    assert_eq!(r.registry.index_by_root(TEST_ROOT_2), 2);

    // Check that old root is now historical
    let data = r.registry.historical_roots(TEST_ROOT_1);
    assert_eq!(data.valid_to, now - 1);
    assert_eq!(data.cid, TEST_IPFS_CID_1);
    assert_eq!(data.leaves, 100);

    // Check new root data
    let data = r.registry.historical_roots(TEST_ROOT_2);
    assert_eq!(data.valid_from, now);
    assert_eq!(data.valid_to, 0); // Special case for latest root
    assert!(!data.revoked);
    assert_eq!(data.cid, TEST_IPFS_CID_2);
    assert_eq!(data.leaves, 200);
}

#[test]
fn test_update_root_with_metadata() {
    let r = setup();
    let now = START_TIMESTAMP;

    // Set a root with specific metadata
    prank(r, ORACLE());
    r
        .registry
        .update_root_with_metadata(
            TEST_ROOT_1,
            0,
            now,
            100,
            TEST_IPFS_CID_1,
            TEST_METADATA_1,
            TEST_METADATA_2,
            TEST_METADATA_3,
        );
    unprank(r);

    // Verify the root was set correctly
    assert_eq!(r.registry.latest_root(), TEST_ROOT_1);
    assert_eq!(r.registry.root_count(), 1);
    assert_eq!(r.registry.root_by_index(1), TEST_ROOT_1);
    assert_eq!(r.registry.index_by_root(TEST_ROOT_1), 1);

    // Check that metadata was correctly stored
    let data = r.registry.historical_roots(TEST_ROOT_1);
    assert_eq!(data.valid_from, now);
    assert_eq!(data.valid_to, 0);
    assert!(!data.revoked);
    assert_eq!(data.leaves, 100);
    assert_eq!(data.cid, TEST_IPFS_CID_1);
    assert_eq!(data.metadata1, TEST_METADATA_1);
    assert_eq!(data.metadata2, TEST_METADATA_2);
    assert_eq!(data.metadata3, TEST_METADATA_3);
}

#[test]
fn test_update_root_with_metadata_historical_roots() {
    let r = setup();
    let mut now = START_TIMESTAMP;

    // First root with metadata
    prank(r, ORACLE());
    r
        .registry
        .update_root_with_metadata(
            TEST_ROOT_1,
            0,
            now,
            100,
            TEST_IPFS_CID_1,
            TEST_METADATA_1,
            TEST_METADATA_2,
            TEST_METADATA_3,
        );
    unprank(r);

    let timestamp1 = now;
    now = timestamp1 + 100;

    // Second root with different metadata
    prank(r, ORACLE());
    r
        .registry
        .update_root_with_metadata(TEST_ROOT_2, TEST_ROOT_1, now, 200, TEST_IPFS_CID_2, 1, 2, 3);
    unprank(r);

    // Verify first root becomes historical with proper validTo
    let data = r.registry.historical_roots(TEST_ROOT_1);
    assert_eq!(data.valid_from, timestamp1);
    assert_eq!(data.valid_to, now - 1);
    assert!(!data.revoked);
    assert_eq!(data.leaves, 100);
    assert_eq!(data.cid, TEST_IPFS_CID_1);
    assert_eq!(data.metadata1, TEST_METADATA_1);
    assert_eq!(data.metadata2, TEST_METADATA_2);
    assert_eq!(data.metadata3, TEST_METADATA_3);
}

#[test]
fn test_update_root_with_metadata_multiple_roots() {
    let r = setup();
    let mut now = START_TIMESTAMP;

    // First root
    prank(r, ORACLE());
    r
        .registry
        .update_root_with_metadata(
            TEST_ROOT_1,
            0,
            now,
            100,
            TEST_IPFS_CID_1,
            TEST_METADATA_1,
            TEST_METADATA_2,
            TEST_METADATA_3,
        );
    unprank(r);

    now += 100;

    // Second root
    prank(r, ORACLE());
    r
        .registry
        .update_root_with_metadata(TEST_ROOT_2, TEST_ROOT_1, now, 200, TEST_IPFS_CID_2, 1, 2, 3);
    unprank(r);

    now += 100;

    // Third root with zero metadata
    prank(r, ORACLE());
    r
        .registry
        .update_root_with_metadata(TEST_ROOT_3, TEST_ROOT_2, now, 300, TEST_IPFS_CID_3, 0, 0, 0);
    unprank(r);

    // Verify third root is now latest
    assert_eq!(r.registry.latest_root(), TEST_ROOT_3);
    assert_eq!(r.registry.root_count(), 3);
    assert_eq!(r.registry.root_by_index(3), TEST_ROOT_3);
    assert_eq!(r.registry.index_by_root(TEST_ROOT_3), 3);

    // Verify second root now has validTo set
    assert_eq!(r.registry.historical_roots(TEST_ROOT_2).valid_to, now - 1);

    // Verify third root details
    let data = r.registry.historical_roots(TEST_ROOT_3);
    assert_eq!(data.valid_from, now);
    assert_eq!(data.valid_to, 0);
    assert!(!data.revoked);
    assert_eq!(data.leaves, 300);
    assert_eq!(data.cid, TEST_IPFS_CID_3);
    assert_eq!(data.metadata1, 0);
    assert_eq!(data.metadata2, 0);
    assert_eq!(data.metadata3, 0);
}

#[test]
fn test_oracle_can_update_root() {
    let r = setup();
    let mut now = START_TIMESTAMP;

    // Oracle updates the root
    oracle_update_root(r, TEST_ROOT_1, 0, now, 100, TEST_IPFS_CID_1);
    assert_eq!(r.registry.latest_root(), TEST_ROOT_1);

    // Oracle updates to a new root
    let timestamp1 = now;
    now = timestamp1 + 100;
    oracle_update_root(r, TEST_ROOT_2, TEST_ROOT_1, now, 200, TEST_IPFS_CID_2);
    assert_eq!(r.registry.latest_root(), TEST_ROOT_2);
}

#[test]
fn test_admin_cannot_update_root() {
    let r = setup();
    prank(r, ADMIN());
    let result = r.safe.update_root(TEST_ROOT_1, 0, START_TIMESTAMP, 100, TEST_IPFS_CID_1);
    unprank(r);
    assert_reverted_with(result, Errors::ONLY_ORACLE);
}

#[test]
fn test_is_root_valid_at_timestamp() {
    let r = setup();
    let timestamp1 = START_TIMESTAMP;

    // Set initial root
    oracle_update_root(r, TEST_ROOT_1, 0, timestamp1, 100, TEST_IPFS_CID_1);

    // Move time forward
    let timestamp2 = timestamp1 + 100;

    // Update to a new root
    oracle_update_root(r, TEST_ROOT_2, TEST_ROOT_1, timestamp2, 200, TEST_IPFS_CID_2);

    // Move time forward again
    let timestamp3 = timestamp2 + 100;

    // Update to a third root
    oracle_update_root(r, TEST_ROOT_3, TEST_ROOT_2, timestamp3, 300, TEST_IPFS_CID_3);

    // testRoot1 should be valid at timestamp1 and timestamp2-1, but not at timestamp2 or later
    assert!(r.registry.is_root_valid_at_timestamp(TEST_ROOT_1, timestamp1));
    assert!(r.registry.is_root_valid_at_timestamp(TEST_ROOT_1, timestamp2 - 1));
    assert!(!r.registry.is_root_valid_at_timestamp(TEST_ROOT_1, timestamp2));
    assert!(!r.registry.is_root_valid_at_timestamp(TEST_ROOT_1, timestamp3));

    // testRoot2 should be valid at timestamp2 and timestamp3-1, but not before timestamp2 or at
    // timestamp3 or later
    assert!(!r.registry.is_root_valid_at_timestamp(TEST_ROOT_2, timestamp1));
    assert!(r.registry.is_root_valid_at_timestamp(TEST_ROOT_2, timestamp2));
    assert!(r.registry.is_root_valid_at_timestamp(TEST_ROOT_2, timestamp3 - 1));
    assert!(!r.registry.is_root_valid_at_timestamp(TEST_ROOT_2, timestamp3));

    // testRoot3 should be valid at timestamp3 and later, but not before
    assert!(!r.registry.is_root_valid_at_timestamp(TEST_ROOT_3, timestamp1));
    assert!(!r.registry.is_root_valid_at_timestamp(TEST_ROOT_3, timestamp2));
    assert!(r.registry.is_root_valid_at_timestamp(TEST_ROOT_3, timestamp3));
    assert!(r.registry.is_root_valid_at_timestamp(TEST_ROOT_3, timestamp3 + 100));
}

#[test]
fn test_revoke_root() {
    let r = setup();
    let initial_timestamp = START_TIMESTAMP;

    // Set initial root
    oracle_update_root(r, TEST_ROOT_1, 0, initial_timestamp, 100, TEST_IPFS_CID_1);

    // Move time forward
    let mid_timestamp = initial_timestamp + 100;

    // Update to a new root
    oracle_update_root(r, TEST_ROOT_2, TEST_ROOT_1, mid_timestamp, 200, TEST_IPFS_CID_2);

    // Revoke the first root
    set_revocation_as(r, ORACLE(), TEST_ROOT_1, true);

    // Check that the root is marked as revoked
    assert!(r.registry.is_root_revoked(TEST_ROOT_1));

    // Check that the revoked root is no longer valid at any timestamp
    assert!(!r.registry.is_root_valid_at_timestamp(TEST_ROOT_1, initial_timestamp));
    assert!(!r.registry.is_root_valid_at_timestamp(TEST_ROOT_1, mid_timestamp - 1));
}

#[test]
fn test_only_admin_or_oracle_can_revoke_root() {
    let r = setup();
    let now = START_TIMESTAMP;

    // Set initial root
    oracle_update_root(r, TEST_ROOT_1, 0, now, 100, TEST_IPFS_CID_1);

    // Oracle can revoke root
    set_revocation_as(r, ORACLE(), TEST_ROOT_1, true);

    // Check that the root is marked as revoked
    assert!(r.registry.is_root_revoked(TEST_ROOT_1));

    // Check that the revoked root is no longer valid
    assert!(!r.registry.is_root_valid_at_timestamp(TEST_ROOT_1, now));

    // Admin can unrevoke root (since modifier is onlyAdminOrOracle)
    set_revocation_as(r, ADMIN(), TEST_ROOT_1, false);
    assert!(!r.registry.is_root_revoked(TEST_ROOT_1));

    // User cannot revoke root
    prank(r, USER());
    let result = r.safe.set_revocation_status(TEST_ROOT_1, true);
    unprank(r);
    assert_reverted_with(result, Errors::ONLY_ADMIN_OR_ORACLE);
}

#[test]
fn test_unrevoke_root() {
    let r = setup();
    let now = START_TIMESTAMP;

    // Set initial root
    oracle_update_root(r, TEST_ROOT_1, 0, now, 100, TEST_IPFS_CID_1);

    // Revoke the root
    set_revocation_as(r, ORACLE(), TEST_ROOT_1, true);

    // Check that the root is marked as revoked
    assert!(r.registry.is_root_revoked(TEST_ROOT_1));

    // Check that the root is not valid
    assert!(!r.registry.is_root_valid_at_timestamp(TEST_ROOT_1, now));

    // Unrevoke the root
    set_revocation_as(r, ORACLE(), TEST_ROOT_1, false);

    // Check that the root is no longer marked as revoked
    assert!(!r.registry.is_root_revoked(TEST_ROOT_1));

    // Check that the root is valid again
    assert!(r.registry.is_root_valid_at_timestamp(TEST_ROOT_1, now));
}

#[test]
fn test_oracle_can_unrevoke_root() {
    let r = setup();
    let now = START_TIMESTAMP;

    // Set initial root
    oracle_update_root(r, TEST_ROOT_1, 0, now, 100, TEST_IPFS_CID_1);

    // Oracle revokes the root
    set_revocation_as(r, ORACLE(), TEST_ROOT_1, true);

    // Oracle unrevokes the root
    set_revocation_as(r, ORACLE(), TEST_ROOT_1, false);

    // Check that the root is no longer marked as revoked
    assert!(!r.registry.is_root_revoked(TEST_ROOT_1));

    // Check that the root is valid again
    assert!(r.registry.is_root_valid_at_timestamp(TEST_ROOT_1, now));
}

#[test]
fn test_set_oracle() {
    let r = setup();
    let now = START_TIMESTAMP;

    // Admin sets a new oracle
    prank(r, ADMIN());
    r.registry.set_oracle(NEW_ORACLE());
    unprank(r);

    // Check that the oracle was updated
    assert_eq!(r.registry.oracle(), NEW_ORACLE());

    // New oracle should be able to update roots
    prank(r, NEW_ORACLE());
    r.registry.update_root(TEST_ROOT_1, 0, now, 100, TEST_IPFS_CID_1);
    unprank(r);
    assert_eq!(r.registry.latest_root(), TEST_ROOT_1);

    // Old oracle should no longer be able to update roots
    prank(r, ORACLE());
    let result = r.safe.update_root(TEST_ROOT_2, TEST_ROOT_1, now, 200, TEST_IPFS_CID_2);
    unprank(r);
    assert_reverted_with(result, Errors::ONLY_ORACLE);
}

#[test]
fn test_only_admin_can_set_oracle() {
    let r = setup();

    // Oracle tries to set a new oracle
    prank(r, ORACLE());
    let result = r.safe.set_oracle(NEW_ORACLE());
    unprank(r);
    assert_reverted_with(result, Errors::ONLY_ADMIN);

    // User tries to set a new oracle
    prank(r, USER());
    let result = r.safe.set_oracle(NEW_ORACLE());
    unprank(r);
    assert_reverted_with(result, Errors::ONLY_ADMIN);
}

#[test]
fn test_only_oracle_can_update_root() {
    let r = setup();
    prank(r, USER());
    let result = r.safe.update_root(TEST_ROOT_1, 0, START_TIMESTAMP, 100, TEST_IPFS_CID_1);
    unprank(r);
    assert_reverted_with(result, Errors::ONLY_ORACLE);
}

#[test]
fn test_only_admin_or_oracle_can_set_revocation_status() {
    let r = setup();

    // Set initial root
    oracle_update_root(r, TEST_ROOT_1, 0, START_TIMESTAMP, 100, TEST_IPFS_CID_1);

    // Admin can set revocation status
    set_revocation_as(r, ADMIN(), TEST_ROOT_1, true);
    assert!(r.registry.is_root_revoked(TEST_ROOT_1));

    // Oracle can set revocation status
    set_revocation_as(r, ORACLE(), TEST_ROOT_1, false);
    assert!(!r.registry.is_root_revoked(TEST_ROOT_1));

    // User cannot set revocation status
    prank(r, USER());
    let result = r.safe.set_revocation_status(TEST_ROOT_1, true);
    unprank(r);
    assert_reverted_with(result, Errors::ONLY_ADMIN_OR_ORACLE);
}

#[test]
fn test_cannot_update_to_zero_root() {
    let r = setup();
    prank(r, ORACLE());
    let result = r.safe.update_root(0, 0, START_TIMESTAMP, 100, TEST_IPFS_CID_1);
    unprank(r);
    assert_reverted_with(result, Errors::ROOT_ZERO);
}

#[test]
fn test_cannot_set_revocation_status_of_non_existent_root() {
    let r = setup();
    prank(r, ORACLE());
    let result = r.safe.set_revocation_status(TEST_ROOT_1, true);
    unprank(r);
    assert_reverted_with(result, Errors::ROOT_MISSING);
}

#[test]
fn test_no_change_if_setting_same_revocation_status() {
    let r = setup();

    // Set initial root
    oracle_update_root(r, TEST_ROOT_1, 0, START_TIMESTAMP, 100, TEST_IPFS_CID_1);

    // Set revocation status to true
    set_revocation_as(r, ORACLE(), TEST_ROOT_1, true);

    // Set revocation status to true again (should be a no-op)
    let mut spy = spy_events();
    set_revocation_as(r, ORACLE(), TEST_ROOT_1, true);
    // Added check (Solidity only emits when the status changes): the no-op emits nothing.
    assert_eq!(spy.get_events().emitted_by(r.address).events.len(), 0);

    // Check that the root is still revoked
    assert!(r.registry.is_root_revoked(TEST_ROOT_1));

    // Set revocation status to false
    set_revocation_as(r, ORACLE(), TEST_ROOT_1, false);

    // Set revocation status to false again (should be a no-op)
    let mut spy = spy_events();
    set_revocation_as(r, ORACLE(), TEST_ROOT_1, false);
    assert_eq!(spy.get_events().emitted_by(r.address).events.len(), 0);

    // Check that the root is still not revoked
    assert!(!r.registry.is_root_revoked(TEST_ROOT_1));
}

#[test]
fn test_pause_affects_root_validity() {
    let r = setup();
    let now = START_TIMESTAMP;

    // Set initial root
    oracle_update_root(r, TEST_ROOT_1, 0, now, 100, TEST_IPFS_CID_1);

    // Verify root is valid
    assert!(r.registry.is_root_valid_at_timestamp(TEST_ROOT_1, now));

    // Pause the contract
    pause_as(r, ADMIN());

    // Verify root is no longer valid when contract is paused
    assert!(!r.registry.is_root_valid_at_timestamp(TEST_ROOT_1, now));

    // Unpause the contract
    unpause_as(r, ADMIN());

    // Verify root is valid again
    assert!(r.registry.is_root_valid_at_timestamp(TEST_ROOT_1, now));
}

#[test]
fn test_cannot_update_root_when_paused() {
    let r = setup();

    // Pause the contract
    pause_as(r, ADMIN());

    // Try to update root while paused
    prank(r, ORACLE());
    let result = r.safe.update_root(TEST_ROOT_1, 0, START_TIMESTAMP, 100, TEST_IPFS_CID_1);
    unprank(r);
    assert_reverted_with(result, Errors::PAUSED);
}

#[test]
fn test_admin_can_pause() {
    let r = setup();
    pause_as(r, ADMIN());
    assert!(r.registry.paused());
}

#[test]
fn test_admin_can_unpause() {
    let r = setup();
    pause_as(r, ADMIN());
    assert!(r.registry.paused());

    unpause_as(r, ADMIN());
    assert!(!r.registry.paused());
}

#[test]
fn test_guardian_can_pause() {
    let r = setup();
    pause_as(r, GUARDIAN());
    assert!(r.registry.paused());
}

#[test]
fn test_guardian_cannot_unpause() {
    let r = setup();
    pause_as(r, ADMIN());
    assert!(r.registry.paused());

    // Guardian tries to unpause the contract
    prank(r, GUARDIAN());
    let result = r.safe.unpause();
    unprank(r);
    assert_reverted_with(result, Errors::ONLY_ADMIN);
}

#[test]
fn test_user_cannot_pause() {
    let r = setup();
    prank(r, USER());
    let result = r.safe.pause();
    unprank(r);
    assert_reverted_with(result, Errors::ONLY_ADMIN_OR_GUARDIAN);
}

#[test]
fn test_user_cannot_unpause() {
    let r = setup();
    pause_as(r, ADMIN());

    prank(r, USER());
    let result = r.safe.unpause();
    unprank(r);
    assert_reverted_with(result, Errors::ONLY_ADMIN);
}

#[test]
fn test_oracle_cannot_pause() {
    let r = setup();
    prank(r, ORACLE());
    let result = r.safe.pause();
    unprank(r);
    assert_reverted_with(result, Errors::ONLY_ADMIN_OR_GUARDIAN);
}

#[test]
fn test_oracle_cannot_unpause() {
    let r = setup();
    pause_as(r, ADMIN());

    prank(r, ORACLE());
    let result = r.safe.unpause();
    unprank(r);
    assert_reverted_with(result, Errors::ONLY_ADMIN);
}

#[test]
fn test_set_guardian() {
    let r = setup();

    // Admin sets a new guardian
    prank(r, ADMIN());
    r.registry.set_guardian(NEW_GUARDIAN());
    unprank(r);

    // Check that the guardian was updated
    assert_eq!(r.registry.guardian(), NEW_GUARDIAN());

    // New guardian should be able to pause
    pause_as(r, NEW_GUARDIAN());
    assert!(r.registry.paused());

    // Old guardian should no longer be able to pause
    unpause_as(r, ADMIN());

    prank(r, GUARDIAN());
    let result = r.safe.pause();
    unprank(r);
    assert_reverted_with(result, Errors::ONLY_ADMIN_OR_GUARDIAN);
    assert!(!r.registry.paused());
}

#[test]
fn test_only_admin_can_set_guardian() {
    let r = setup();

    // Oracle tries to set guardian
    prank(r, ORACLE());
    let result = r.safe.set_guardian(NEW_GUARDIAN());
    unprank(r);
    assert_reverted_with(result, Errors::ONLY_ADMIN);

    // Guardian tries to set guardian
    prank(r, GUARDIAN());
    let result = r.safe.set_guardian(NEW_GUARDIAN());
    unprank(r);
    assert_reverted_with(result, Errors::ONLY_ADMIN);

    // User tries to set guardian
    prank(r, USER());
    let result = r.safe.set_guardian(NEW_GUARDIAN());
    unprank(r);
    assert_reverted_with(result, Errors::ONLY_ADMIN);
}

#[test]
fn test_set_guardian_to_zero_address() {
    let r = setup();

    // Verify guardian is set initially
    assert_eq!(r.registry.guardian(), GUARDIAN());

    // Admin sets guardian to zero address (removing the role)
    prank(r, ADMIN());
    r.registry.set_guardian(zero_address());
    unprank(r);

    // Check that the guardian was updated
    assert_eq!(r.registry.guardian(), zero_address());
}

#[test]
fn test_guardian_updated_event() {
    let r = setup();
    let mut spy = spy_events();

    prank(r, ADMIN());
    r.registry.set_guardian(NEW_GUARDIAN());
    unprank(r);

    spy
        .assert_emitted(
            @array![
                (
                    r.address,
                    RegistryInstance::Event::GuardianUpdated(
                        RegistryInstance::GuardianUpdated {
                            old_guardian: GUARDIAN(), new_guardian: NEW_GUARDIAN(),
                        },
                    ),
                ),
            ],
        );
}

#[test]
fn test_pause_emits_event() {
    let r = setup();
    let mut spy = spy_events();

    pause_as(r, ADMIN());

    spy
        .assert_emitted(
            @array![
                (
                    r.address,
                    RegistryInstance::Event::PausedStatusChanged(
                        RegistryInstance::PausedStatusChanged { paused: true },
                    ),
                ),
            ],
        );
}

#[test]
fn test_unpause_emits_event() {
    let r = setup();
    pause_as(r, ADMIN());

    let mut spy = spy_events();
    unpause_as(r, ADMIN());

    spy
        .assert_emitted(
            @array![
                (
                    r.address,
                    RegistryInstance::Event::PausedStatusChanged(
                        RegistryInstance::PausedStatusChanged { paused: false },
                    ),
                ),
            ],
        );
}

#[test]
fn test_pause_and_unpause_multiple_times() {
    let r = setup();

    // First pause
    pause_as(r, ADMIN());
    assert!(r.registry.paused());

    // First unpause
    unpause_as(r, ADMIN());
    assert!(!r.registry.paused());

    // Second pause by guardian
    pause_as(r, GUARDIAN());
    assert!(r.registry.paused());

    // Second unpause
    unpause_as(r, ADMIN());
    assert!(!r.registry.paused());

    // Third pause
    pause_as(r, ADMIN());
    assert!(r.registry.paused());

    // Third unpause
    unpause_as(r, ADMIN());
    assert!(!r.registry.paused());
}

#[test]
fn test_set_root_validation_mode() {
    let r = setup();

    // Check initial mode is LATEST_ONLY
    assert_eq!(r.registry.root_validation_mode(), RootValidationMode::LatestOnly);

    // Admin changes mode to VALID_AT_TIMESTAMP
    set_mode_as(r, ADMIN(), RootValidationMode::ValidAtTimestamp);
    assert_eq!(r.registry.root_validation_mode(), RootValidationMode::ValidAtTimestamp);

    // Admin changes mode to LATEST_AND_PREVIOUS
    set_mode_as(r, ADMIN(), RootValidationMode::LatestAndPrevious);
    assert_eq!(r.registry.root_validation_mode(), RootValidationMode::LatestAndPrevious);
}

#[test]
fn test_only_admin_or_oracle_can_set_root_validation_mode() {
    let r = setup();

    // Admin can set mode
    set_mode_as(r, ADMIN(), RootValidationMode::ValidAtTimestamp);
    assert_eq!(r.registry.root_validation_mode(), RootValidationMode::ValidAtTimestamp);

    // Oracle can set mode
    set_mode_as(r, ORACLE(), RootValidationMode::LatestAndPrevious);
    assert_eq!(r.registry.root_validation_mode(), RootValidationMode::LatestAndPrevious);

    // User cannot set mode
    prank(r, USER());
    let result = r.safe.set_root_validation_mode(RootValidationMode::ValidAtTimestamp);
    unprank(r);
    assert_reverted_with(result, Errors::ONLY_ADMIN_OR_ORACLE);
}

#[test]
fn test_latest_and_previous_mode_with_single_root() {
    let r = setup();
    let now = START_TIMESTAMP;

    set_mode_as(r, ADMIN(), RootValidationMode::LatestAndPrevious);

    // Set initial root
    oracle_update_root(r, TEST_ROOT_1, 0, now, 100, TEST_IPFS_CID_1);

    // Only the latest root should be valid
    assert!(r.registry.is_root_valid(TEST_ROOT_1, now));
    assert!(!r.registry.is_root_valid(TEST_ROOT_2, now));
}

#[test]
fn test_latest_and_previous_mode_with_two_roots() {
    let r = setup();
    let mut now = START_TIMESTAMP;

    set_mode_as(r, ADMIN(), RootValidationMode::LatestAndPrevious);

    // Set first root
    oracle_update_root(r, TEST_ROOT_1, 0, now, 100, TEST_IPFS_CID_1);

    // Move time forward
    now += 100;

    // Set second root
    oracle_update_root(r, TEST_ROOT_2, TEST_ROOT_1, now, 200, TEST_IPFS_CID_2);

    // Both latest (testRoot2) and previous (testRoot1) should be valid
    assert!(r.registry.is_root_valid(TEST_ROOT_2, now)); // Latest
    assert!(r.registry.is_root_valid(TEST_ROOT_1, now)); // Previous
    assert!(!r.registry.is_root_valid(TEST_ROOT_3, now)); // Non-existent
}

#[test]
fn test_latest_and_previous_mode_with_three_roots() {
    let r = setup();

    set_mode_as(r, ADMIN(), RootValidationMode::LatestAndPrevious);

    let now = set_three_roots(r);

    // Only latest (testRoot3) and previous (testRoot2) should be valid
    assert!(r.registry.is_root_valid(TEST_ROOT_3, now)); // Latest
    assert!(r.registry.is_root_valid(TEST_ROOT_2, now)); // Previous
    assert!(!r.registry.is_root_valid(TEST_ROOT_1, now)); // Older than previous
}

#[test]
fn test_latest_and_previous_mode_switching_behavior() {
    let r = setup();

    // Set three roots
    let now = set_three_roots(r);

    // In LATEST_ONLY mode, only testRoot3 should be valid
    set_mode_as(r, ADMIN(), RootValidationMode::LatestOnly);
    assert!(r.registry.is_root_valid(TEST_ROOT_3, now));
    assert!(!r.registry.is_root_valid(TEST_ROOT_2, now));
    assert!(!r.registry.is_root_valid(TEST_ROOT_1, now));

    // Switch to LATEST_AND_PREVIOUS mode
    set_mode_as(r, ADMIN(), RootValidationMode::LatestAndPrevious);
    assert!(r.registry.is_root_valid(TEST_ROOT_3, now)); // Latest
    assert!(r.registry.is_root_valid(TEST_ROOT_2, now)); // Previous
    assert!(!r.registry.is_root_valid(TEST_ROOT_1, now)); // Older

    // Switch to VALID_AT_TIMESTAMP mode
    set_mode_as(r, ADMIN(), RootValidationMode::ValidAtTimestamp);
    // Only testRoot3 should be valid at the current timestamp because it's the latest
    assert!(r.registry.is_root_valid(TEST_ROOT_3, now));
    // testRoot2 and testRoot1 are not valid at current timestamp because their validTo has passed
    assert!(!r.registry.is_root_valid(TEST_ROOT_2, now));
    assert!(!r.registry.is_root_valid(TEST_ROOT_1, now));
}

#[test]
fn test_latest_and_previous_mode_with_no_roots() {
    let r = setup();
    // No roots have been set; all roots should be invalid
    assert!(!r.registry.is_root_valid(TEST_ROOT_1, START_TIMESTAMP));
    assert!(!r.registry.is_root_valid(TEST_ROOT_2, START_TIMESTAMP));
}

#[test]
fn test_revoked_root_in_latest_only_mode() {
    let r = setup();
    let now = START_TIMESTAMP;

    set_mode_as(r, ADMIN(), RootValidationMode::LatestOnly);

    // Set initial root
    oracle_update_root(r, TEST_ROOT_1, 0, now, 100, TEST_IPFS_CID_1);

    // Verify root is valid
    assert!(r.registry.is_root_valid(TEST_ROOT_1, now));

    // Revoke the root
    set_revocation_as(r, ORACLE(), TEST_ROOT_1, true);

    // Verify root is no longer valid even though it's the latest
    assert!(!r.registry.is_root_valid(TEST_ROOT_1, now));
}

#[test]
fn test_revoked_root_in_latest_and_previous_mode() {
    let r = setup();
    let mut now = START_TIMESTAMP;

    set_mode_as(r, ADMIN(), RootValidationMode::LatestAndPrevious);

    // Set first root
    oracle_update_root(r, TEST_ROOT_1, 0, now, 100, TEST_IPFS_CID_1);

    // Move time forward and set second root
    now += 100;
    oracle_update_root(r, TEST_ROOT_2, TEST_ROOT_1, now, 200, TEST_IPFS_CID_2);

    // Both roots should be valid
    assert!(r.registry.is_root_valid(TEST_ROOT_2, now)); // Latest
    assert!(r.registry.is_root_valid(TEST_ROOT_1, now)); // Previous

    // Revoke the latest root
    set_revocation_as(r, ORACLE(), TEST_ROOT_2, true);

    // Latest root should now be invalid
    assert!(!r.registry.is_root_valid(TEST_ROOT_2, now));
    // Previous root should still be valid
    assert!(r.registry.is_root_valid(TEST_ROOT_1, now));

    // Revoke the previous root as well
    set_revocation_as(r, ORACLE(), TEST_ROOT_1, true);

    // Both roots should now be invalid
    assert!(!r.registry.is_root_valid(TEST_ROOT_2, now));
    assert!(!r.registry.is_root_valid(TEST_ROOT_1, now));
}

#[test]
fn test_revoked_root_in_all_modes() {
    let r = setup();

    // Set three roots
    let now = set_three_roots(r);

    // Revoke testRoot2
    set_revocation_as(r, ORACLE(), TEST_ROOT_2, true);

    // In LATEST_ONLY mode, testRoot2 should be invalid (not latest + revoked)
    set_mode_as(r, ADMIN(), RootValidationMode::LatestOnly);
    assert!(!r.registry.is_root_valid(TEST_ROOT_2, now));
    assert!(r.registry.is_root_valid(TEST_ROOT_3, now)); // Latest is not revoked

    // In LATEST_AND_PREVIOUS mode, testRoot2 should be invalid (is previous but revoked)
    set_mode_as(r, ADMIN(), RootValidationMode::LatestAndPrevious);
    assert!(!r.registry.is_root_valid(TEST_ROOT_2, now)); // Previous but revoked
    assert!(r.registry.is_root_valid(TEST_ROOT_3, now)); // Latest is not revoked

    // In VALID_AT_TIMESTAMP mode, testRoot2 should be invalid (revoked)
    set_mode_as(r, ADMIN(), RootValidationMode::ValidAtTimestamp);
    assert!(!r.registry.is_root_valid(TEST_ROOT_2, now)); // Revoked
}

#[test]
fn test_valid_within_window_mode() {
    let r = setup();

    // Set up a validity window of 300 seconds (5 minutes) and set mode to VALID_WITHIN_WINDOW
    let window_size: u64 = 300;
    prank(r, ADMIN());
    r.registry.set_validity_window(window_size);
    unprank(r);
    set_mode_as(r, ADMIN(), RootValidationMode::ValidWithinWindow);

    // Time tracking (Foundry starts at block.timestamp = 1)
    let t0 = START_TIMESTAMP;

    // Create first root at t0 (valid from t0 to t1-1)
    oracle_update_root(r, TEST_ROOT_1, 0, t0, 100, TEST_IPFS_CID_1);

    // Create second root at t0 + 200 (valid from t0+200 to t2-1)
    let t1 = t0 + 200;
    oracle_update_root(r, TEST_ROOT_2, TEST_ROOT_1, t1, 200, TEST_IPFS_CID_2);

    // Create third root at t0 + 500 (valid from t0+500 onwards, this is the latest)
    let t2 = t0 + 500;
    oracle_update_root(r, TEST_ROOT_3, TEST_ROOT_2, t2, 300, TEST_IPFS_CID_3);

    // Move to t0 + 700 for testing; window is [t0 + 400, t0 + 700]
    let test_time = t0 + 700;

    // testRoot1 ended at t0+199, before window start (t0+400): INVALID
    assert!(
        !r.registry.is_root_valid(TEST_ROOT_1, test_time),
        "testRoot1 should be invalid (ended before window)",
    );
    // testRoot2 valid t0+200..t0+499 overlaps the window: VALID
    assert!(
        r.registry.is_root_valid(TEST_ROOT_2, test_time),
        "testRoot2 should be valid (overlaps with window)",
    );
    // testRoot3 is the latest root: always VALID (ignoring window)
    assert!(
        r.registry.is_root_valid(TEST_ROOT_3, test_time), "testRoot3 should be valid (latest root)"
    );

    // Later time where even testRoot2 falls outside the window: [t0+700, t0+10000]
    let later_time = t0 + 10000;
    assert!(
        !r.registry.is_root_valid(TEST_ROOT_1, later_time),
        "testRoot1 should be invalid at later time",
    );
    assert!(
        !r.registry.is_root_valid(TEST_ROOT_2, later_time),
        "testRoot2 should be invalid (ended before window)",
    );
    assert!(
        r.registry.is_root_valid(TEST_ROOT_3, later_time),
        "testRoot3 should still be valid (latest root)",
    );

    // Revoke testRoot2 and check it's invalid even within its window
    let mid_time = t0 + 450; // Window: [t0+150, t0+450]

    // Before revocation, testRoot2 should be valid
    assert!(
        r.registry.is_root_valid(TEST_ROOT_2, mid_time),
        "testRoot2 should be valid before revocation",
    );

    set_revocation_as(r, ORACLE(), TEST_ROOT_2, true);

    // After revocation, testRoot2 should be invalid even though it's within the window
    assert!(
        !r.registry.is_root_valid(TEST_ROOT_2, mid_time),
        "testRoot2 should be invalid after revocation",
    );

    // Revoked latest root is also invalid
    set_revocation_as(r, ORACLE(), TEST_ROOT_3, true);
    assert!(
        !r.registry.is_root_valid(TEST_ROOT_3, later_time),
        "testRoot3 should be invalid when revoked",
    );

    // Edge case: root's validTo is exactly at window start
    set_revocation_as(r, ORACLE(), TEST_ROOT_2, false);

    // timestamp = t0 + 499 + 300 = t0 + 799; window [t0+499, t0+799]; validTo (t0+499) >= start
    let edge_time = t0 + 799;
    assert!(
        r.registry.is_root_valid(TEST_ROOT_2, edge_time),
        "testRoot2 should be valid when validTo equals window start",
    );
}

#[test]
fn test_can_update_first_root_with_zero_current_root() {
    let r = setup();
    oracle_update_root(r, TEST_ROOT_1, 0, START_TIMESTAMP, 100, TEST_IPFS_CID_1);
    assert_eq!(r.registry.latest_root(), TEST_ROOT_1);
    assert_eq!(r.registry.root_count(), 1);
}

#[test]
fn test_cannot_update_root_with_wrong_current_root() {
    let r = setup();
    let mut now = START_TIMESTAMP;

    // Set initial root
    oracle_update_root(r, TEST_ROOT_1, 0, now, 100, TEST_IPFS_CID_1);
    assert_eq!(r.registry.latest_root(), TEST_ROOT_1);

    now += 1;

    // Try to update with wrong currentRoot (should be testRoot1)
    prank(r, ORACLE());
    let result = r.safe.update_root(TEST_ROOT_2, 0, now, 200, TEST_IPFS_CID_2);
    unprank(r);
    assert_reverted_with(result, Errors::CURRENT_ROOT_MISMATCH);

    // Try to update with wrong currentRoot (using testRoot2 when it should be testRoot1)
    prank(r, ORACLE());
    let result = r.safe.update_root(TEST_ROOT_2, TEST_ROOT_2, now, 200, TEST_IPFS_CID_2);
    unprank(r);
    assert_reverted_with(result, Errors::CURRENT_ROOT_MISMATCH);

    // Update with correct currentRoot should work
    oracle_update_root(r, TEST_ROOT_2, TEST_ROOT_1, now, 200, TEST_IPFS_CID_2);
    assert_eq!(r.registry.latest_root(), TEST_ROOT_2);
}

// =============================================================================================
// Added: batch_update_roots (no tests in the Solidity suite). Expectations follow
// RegistryInstance.sol `batchUpdateRoots`.
// =============================================================================================

const BATCH_ROOT_A: u256 = 0xa1;
const BATCH_ROOT_B: u256 = 0xb2;
const BATCH_ROOT_C: u256 = 0xc3;

fn root_input(root: u256, valid_from: u64, valid_to: u64, leaves: u64) -> RootInput {
    RootInput {
        root,
        valid_from,
        valid_to,
        revoked: false,
        leaves,
        cid: root + 1000,
        metadata1: root + 1,
        metadata2: root + 2,
        metadata3: root + 3,
    }
}

fn batch_as(
    r: Instance, caller: ContractAddress, roots: Span<RootInput>,
) -> Result<(), Array<felt252>> {
    prank(r, caller);
    let result = r.safe.batch_update_roots(roots);
    unprank(r);
    result
}

/// Registry with TEST_ROOT_1 as the latest root, valid from 1000.
fn setup_with_latest() -> Instance {
    let r = setup();
    oracle_update_root(r, TEST_ROOT_1, 0, 1000, 100, TEST_IPFS_CID_1);
    r
}

fn raw_event(event: @RegistryInstance::Event) -> snforge_std::Event {
    let mut keys = array![];
    let mut data = array![];
    starknet::Event::append_keys_and_data(event, ref keys, ref data);
    snforge_std::Event { keys, data }
}

fn root_updated(
    old_root: u256, new_root: u256, root_index: u64, valid_from: u64, leaves: u64,
) -> RegistryInstance::Event {
    RegistryInstance::Event::RootUpdated(
        RegistryInstance::RootUpdated { old_root, new_root, root_index, valid_from, leaves },
    )
}

fn assert_stored(r: Instance, input: RootInput) {
    let expected = HistoricalRoot {
        valid_from: input.valid_from,
        valid_to: input.valid_to,
        revoked: input.revoked,
        leaves: input.leaves,
        cid: input.cid,
        metadata1: input.metadata1,
        metadata2: input.metadata2,
        metadata3: input.metadata3,
    };
    assert_eq!(r.registry.historical_roots(input.root), expected);
}

#[test]
fn test_batch_update_roots() {
    let r = setup_with_latest();
    let a = root_input(BATCH_ROOT_A, 2000, 2999, 10);
    let mut b = root_input(BATCH_ROOT_B, 3000, 3999, 20);
    b.revoked = true; // stored as given
    let c = root_input(BATCH_ROOT_C, 4000, 0, 30);

    let mut spy = spy_events();
    batch_as(r, ORACLE(), array![a, b, c].span()).unwrap();

    // Indices continue after the existing root
    assert_eq!(r.registry.root_count(), 4);
    assert_eq!(r.registry.root_by_index(2), BATCH_ROOT_A);
    assert_eq!(r.registry.root_by_index(3), BATCH_ROOT_B);
    assert_eq!(r.registry.root_by_index(4), BATCH_ROOT_C);
    assert_eq!(r.registry.index_by_root(BATCH_ROOT_A), 2);
    assert_eq!(r.registry.index_by_root(BATCH_ROOT_B), 3);
    assert_eq!(r.registry.index_by_root(BATCH_ROOT_C), 4);

    // The last root becomes the latest
    assert_eq!(r.registry.latest_root(), BATCH_ROOT_C);

    // Every root is stored exactly as given (including revoked and metadata)
    assert_stored(r, a);
    assert_stored(r, b);
    assert_stored(r, c);
    assert!(r.registry.is_root_revoked(BATCH_ROOT_B));

    // The previous latest root is closed at the LAST root's valid_from - 1 (Solidity:
    // `oldLatestRoot.validTo = historicalRoots[newLatestRoot].validFrom - 1`), not the first's.
    let old = r.registry.historical_roots(TEST_ROOT_1);
    assert_eq!(old.valid_to, 3999);
    assert_eq!(old.valid_from, 1000);
    assert_eq!(old.leaves, 100);

    // One RootUpdated per root, in order, each chained to the previous root
    let events = spy.get_events().emitted_by(r.address).events;
    let expected = array![
        root_updated(TEST_ROOT_1, BATCH_ROOT_A, 2, 2000, 10),
        root_updated(BATCH_ROOT_A, BATCH_ROOT_B, 3, 3000, 20),
        root_updated(BATCH_ROOT_B, BATCH_ROOT_C, 4, 4000, 30),
    ];
    assert_eq!(events.len(), expected.len());
    for i in 0..expected.len() {
        let (from, event) = events.at(i);
        assert_eq!(*from, r.address);
        assert_eq!(event, @raw_event(expected.at(i)));
    }
}

#[test]
fn test_batch_update_roots_on_empty_registry() {
    let r = setup();
    let a = root_input(BATCH_ROOT_A, 1, 99, 10);
    let b = root_input(BATCH_ROOT_B, 100, 0, 20);

    let mut spy = spy_events();
    batch_as(r, ORACLE(), array![a, b].span()).unwrap();

    assert_eq!(r.registry.root_count(), 2);
    assert_eq!(r.registry.latest_root(), BATCH_ROOT_B);
    assert_stored(r, a);
    assert_stored(r, b);

    // First event's old_root is zero (no previous latest root)
    let events = spy.get_events().emitted_by(r.address).events;
    assert_eq!(events.len(), 2);
    let (_, first) = events.at(0);
    assert_eq!(first, @raw_event(@root_updated(0, BATCH_ROOT_A, 1, 1, 10)));
    let (_, second) = events.at(1);
    assert_eq!(second, @raw_event(@root_updated(BATCH_ROOT_A, BATCH_ROOT_B, 2, 100, 20)));

    // Validity follows the stored windows
    set_mode_as(r, ADMIN(), RootValidationMode::ValidAtTimestamp);
    assert!(r.registry.is_root_valid(BATCH_ROOT_A, 99));
    assert!(!r.registry.is_root_valid(BATCH_ROOT_A, 100));
    assert!(r.registry.is_root_valid(BATCH_ROOT_B, 100));
}

#[test]
fn test_batch_update_roots_single_root() {
    let r = setup_with_latest();
    batch_as(r, ORACLE(), array![root_input(BATCH_ROOT_A, 1001, 0, 1)].span()).unwrap();
    assert_eq!(r.registry.latest_root(), BATCH_ROOT_A);
    assert_eq!(r.registry.root_count(), 2);
    assert_eq!(r.registry.historical_roots(TEST_ROOT_1).valid_to, 1000);
}

#[test]
fn test_batch_update_roots_then_update_root() {
    let r = setup_with_latest();
    batch_as(
        r,
        ORACLE(),
        array![root_input(BATCH_ROOT_A, 2000, 2999, 10), root_input(BATCH_ROOT_B, 3000, 0, 20)]
            .span(),
    )
        .unwrap();

    // update_root continues from the batch's last root
    oracle_update_root(r, TEST_ROOT_2, BATCH_ROOT_B, 3500, 200, TEST_IPFS_CID_2);
    assert_eq!(r.registry.latest_root(), TEST_ROOT_2);
    assert_eq!(r.registry.root_count(), 4);
    assert_eq!(r.registry.historical_roots(BATCH_ROOT_B).valid_to, 3499);
}

#[test]
fn test_batch_update_roots_last_root_valid_to_not_checked() {
    // Solidity only checks valid_to for roots before the last one, so the last root may carry
    // any valid_to, even one before its valid_from.
    let r = setup();
    batch_as(
        r,
        ORACLE(),
        array![root_input(BATCH_ROOT_A, 100, 199, 10), root_input(BATCH_ROOT_B, 300, 5, 20)].span(),
    )
        .unwrap();
    assert_eq!(r.registry.latest_root(), BATCH_ROOT_B);
    assert_eq!(r.registry.historical_roots(BATCH_ROOT_B).valid_to, 5);
}

#[test]
fn test_batch_update_roots_empty_array() {
    let r = setup_with_latest();
    let result = batch_as(r, ORACLE(), array![].span());
    assert_reverted_with(result, Errors::EMPTY_BATCH);
}

#[test]
fn test_batch_update_roots_zero_root() {
    let r = setup_with_latest();
    let result = batch_as(
        r,
        ORACLE(),
        array![root_input(BATCH_ROOT_A, 2000, 2999, 10), root_input(0, 3000, 0, 20)].span(),
    );
    assert_reverted_with(result, Errors::ROOT_ZERO);
    // The whole batch reverts: nothing from the first entry is kept
    assert_eq!(r.registry.root_count(), 1);
    assert_eq!(r.registry.index_by_root(BATCH_ROOT_A), 0);
    assert_eq!(r.registry.latest_root(), TEST_ROOT_1);
}

#[test]
fn test_batch_update_roots_duplicate_of_existing_root() {
    let r = setup_with_latest();
    let result = batch_as(r, ORACLE(), array![root_input(TEST_ROOT_1, 2000, 0, 10)].span());
    assert_reverted_with(result, Errors::ROOT_EXISTS);
}

#[test]
fn test_batch_update_roots_duplicate_within_batch() {
    let r = setup_with_latest();
    let result = batch_as(
        r,
        ORACLE(),
        array![root_input(BATCH_ROOT_A, 2000, 2999, 10), root_input(BATCH_ROOT_A, 3000, 0, 20)]
            .span(),
    );
    assert_reverted_with(result, Errors::ROOT_EXISTS);
    assert_eq!(r.registry.root_count(), 1);
}

#[test]
fn test_batch_update_roots_zero_leaves() {
    let r = setup_with_latest();
    let result = batch_as(r, ORACLE(), array![root_input(BATCH_ROOT_A, 2000, 0, 0)].span());
    assert_reverted_with(result, Errors::LEAVES_ZERO);
}

#[test]
fn test_batch_update_roots_first_root_not_after_latest() {
    let r = setup_with_latest(); // latest valid_from = 1000
    let result = batch_as(r, ORACLE(), array![root_input(BATCH_ROOT_A, 1000, 0, 10)].span());
    assert_reverted_with(result, Errors::FIRST_NOT_AFTER_LATEST);

    let result = batch_as(r, ORACLE(), array![root_input(BATCH_ROOT_A, 999, 0, 10)].span());
    assert_reverted_with(result, Errors::FIRST_NOT_AFTER_LATEST);
}

#[test]
fn test_batch_update_roots_root_not_after_previous_valid_to() {
    let r = setup_with_latest();
    let result = batch_as(
        r,
        ORACLE(),
        array![root_input(BATCH_ROOT_A, 2000, 2999, 10), root_input(BATCH_ROOT_B, 2999, 0, 20)]
            .span(),
    );
    assert_reverted_with(result, Errors::NOT_AFTER_PREVIOUS);
}

#[test]
fn test_batch_update_roots_valid_to_zero_before_last_root() {
    let r = setup_with_latest();
    let result = batch_as(
        r,
        ORACLE(),
        array![root_input(BATCH_ROOT_A, 2000, 0, 10), root_input(BATCH_ROOT_B, 3000, 0, 20)].span(),
    );
    assert_reverted_with(result, Errors::VALID_TO_ZERO);
}

#[test]
fn test_batch_update_roots_valid_to_before_valid_from() {
    let r = setup_with_latest();
    let result = batch_as(
        r,
        ORACLE(),
        array![root_input(BATCH_ROOT_A, 2000, 1999, 10), root_input(BATCH_ROOT_B, 3000, 0, 20)]
            .span(),
    );
    assert_reverted_with(result, Errors::VALID_TO_BEFORE_FROM);

    // valid_to == valid_from is allowed (one-second root)
    batch_as(
        r,
        ORACLE(),
        array![root_input(BATCH_ROOT_A, 2000, 2000, 10), root_input(BATCH_ROOT_B, 2001, 0, 20)]
            .span(),
    )
        .unwrap();
    assert_eq!(r.registry.latest_root(), BATCH_ROOT_B);
}

#[test]
fn test_batch_update_roots_only_oracle() {
    let r = setup_with_latest();
    let roots = array![root_input(BATCH_ROOT_A, 2000, 0, 10)].span();
    assert_reverted_with(batch_as(r, ADMIN(), roots), Errors::ONLY_ORACLE);
    assert_reverted_with(batch_as(r, USER(), roots), Errors::ONLY_ORACLE);
    assert_reverted_with(batch_as(r, GUARDIAN(), roots), Errors::ONLY_ORACLE);
}

#[test]
fn test_batch_update_roots_when_paused() {
    let r = setup_with_latest();
    pause_as(r, GUARDIAN());
    let result = batch_as(r, ORACLE(), array![root_input(BATCH_ROOT_A, 2000, 0, 10)].span());
    assert_reverted_with(result, Errors::PAUSED);
}

// =============================================================================================
// Added: the two intentional differences from the EVM contract
// =============================================================================================

/// Difference 1. RegistryInstance.sol: `uint256 windowStart = timestamp - validityWindowSecs;`
/// reverts on underflow when `timestamp < validityWindowSecs`, and RootRegistry.sol's try/catch
/// turns that revert into `false`. The Cairo instance returns `false` directly.
#[test]
fn test_valid_within_window_timestamp_below_window_returns_false() {
    let r = setup(); // window = 3600
    set_mode_as(r, ADMIN(), RootValidationMode::ValidWithinWindow);
    oracle_update_root(r, TEST_ROOT_1, 0, 1, 100, TEST_IPFS_CID_1);
    oracle_update_root(r, TEST_ROOT_2, TEST_ROOT_1, 101, 200, TEST_IPFS_CID_2);

    // Solidity would revert here (underflow); Cairo returns false.
    assert!(!r.registry.is_root_valid(TEST_ROOT_1, 50));
    assert!(!r.registry.is_root_valid(TEST_ROOT_1, DEFAULT_VALIDITY_WINDOW - 1));
    // At timestamp == window the subtraction is fine in both: window [0, 3600] overlaps [1, 100]
    assert!(r.registry.is_root_valid(TEST_ROOT_1, DEFAULT_VALIDITY_WINDOW));
    // The latest root is answered before the subtraction, in Solidity too: still true
    assert!(r.registry.is_root_valid(TEST_ROOT_2, 50));

    // Through RootRegistry the result matches the EVM (try/catch -> false)
    let root = deploy_root_registry(ADMIN(), GUARDIAN());
    start_cheat_caller_address(root.address, ADMIN());
    root.registry.add_registry(1, r.address);
    stop_cheat_caller_address(root.address);
    assert!(!root.registry.is_root_valid(1, TEST_ROOT_1, 50));
    assert!(root.registry.is_root_valid(1, TEST_ROOT_2, 50));
}

/// Difference 2. With no guardian set (zero), a zero caller must not be able to pause. In
/// Solidity `msg.sender == guardian` with both zero would pass (msg.sender is never zero on EVM).
#[test]
fn test_zero_guardian_never_matches_caller() {
    let r = instance_at(
        try_deploy_instance(
            ADMIN(),
            ORACLE(),
            zero_address(),
            DEFAULT_TREE_HEIGHT,
            default_validation_mode(),
            DEFAULT_VALIDITY_WINDOW,
        )
            .unwrap(),
    );
    prank(r, zero_address());
    let result = r.safe.pause();
    unprank(r);
    assert_reverted_with(result, Errors::ONLY_ADMIN_OR_GUARDIAN);
    assert!(!r.registry.paused());

    // The admin can still pause
    pause_as(r, ADMIN());
    assert!(r.registry.paused());
}
