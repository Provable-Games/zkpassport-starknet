// SPDX-License-Identifier: Apache-2.0
// Ported from ZKPassport's code (Copyright © 2026 ZKPassport, Apache-2.0) and changed for
// Starknet. See NOTICE.

//! Port of registry-contracts/test/RootRegistry.t.sol (33 tests, same order and names in
//! snake_case), followed by a few added checks against a real `RegistryInstance` (the Solidity
//! suite only uses `MockRegistry`).

use snforge_std::{
    EventSpyAssertionsTrait, spy_events, start_cheat_caller_address, stop_cheat_caller_address,
};
use starknet::ContractAddress;
use zkpassport_registry::interfaces::{
    IRegistryInstanceDispatcherTrait, IRootRegistryDispatcherTrait,
    IRootRegistrySafeDispatcherTrait,
};
use zkpassport_registry::root_registry::RootRegistry;
use zkpassport_registry::root_registry::RootRegistry::Errors;
use zkpassport_registry::types::RootValidationMode;
use crate::helpers::{
    ANOTHER_REGISTRY_ID, CERTIFICATE_REGISTRY_ID, CIRCUIT_REGISTRY_ID, DEFAULT_TREE_HEIGHT,
    DEFAULT_VALIDITY_WINDOW, NON_EXISTENT_REGISTRY_ID, Root, START_TIMESTAMP, TEST_CONFIG_KEY,
    TEST_CONFIG_KEY_1, TEST_CONFIG_KEY_2, TEST_CONFIG_VALUE, TEST_CONFIG_VALUE_1,
    TEST_CONFIG_VALUE_2, TEST_IPFS_CID_1, TEST_ROOT, TEST_ROOT_1, assert_reverted_with,
    deploy_instance, deploy_root_registry, zero_address,
};
use crate::mock_registry::{
    IMockRegistryDispatcher, IMockRegistryDispatcherTrait, deploy_mock_registry,
};

// makeAddr("admin") etc.; any distinct non-zero addresses do
fn admin() -> ContractAddress {
    'admin'.try_into().unwrap()
}
fn guardian() -> ContractAddress {
    'guardian'.try_into().unwrap()
}
fn user() -> ContractAddress {
    'user'.try_into().unwrap()
}
fn multisig() -> ContractAddress {
    'multisig'.try_into().unwrap()
}

#[derive(Drop, Copy)]
struct Setup {
    r: Root,
    mock_valid: ContractAddress,
    mock_invalid: ContractAddress,
}

/// `setUp()`
fn setup() -> Setup {
    Setup {
        r: deploy_root_registry(admin(), guardian()),
        mock_valid: deploy_mock_registry(true),
        mock_invalid: deploy_mock_registry(false),
    }
}

fn prank(r: Root, caller: ContractAddress) {
    start_cheat_caller_address(r.address, caller);
}

fn unprank(r: Root) {
    stop_cheat_caller_address(r.address);
}

fn add_registry_as(r: Root, caller: ContractAddress, id: u256, address: ContractAddress) {
    prank(r, caller);
    r.registry.add_registry(id, address);
    unprank(r);
}

fn update_registry_as(r: Root, caller: ContractAddress, id: u256, address: ContractAddress) {
    prank(r, caller);
    r.registry.update_registry(id, address);
    unprank(r);
}

fn remove_registry_as(r: Root, caller: ContractAddress, id: u256) {
    prank(r, caller);
    r.registry.remove_registry(id);
    unprank(r);
}

fn pause_as(r: Root, caller: ContractAddress) {
    prank(r, caller);
    r.registry.pause();
    unprank(r);
}

fn unpause_as(r: Root, caller: ContractAddress) {
    prank(r, caller);
    r.registry.unpause();
    unprank(r);
}

fn update_config_as(r: Root, caller: ContractAddress, key: u256, value: u256) {
    prank(r, caller);
    r.registry.update_config(key, value);
    unprank(r);
}

// =============================================================================================
// Ported from RootRegistry.t.sol
// =============================================================================================

#[test]
fn test_deployment() {
    let mut spy = spy_events();
    let new_registry = deploy_root_registry(admin(), guardian());

    spy
        .assert_emitted(
            @array![
                (
                    new_registry.address,
                    RootRegistry::Event::RootRegistryDeployed(
                        RootRegistry::RootRegistryDeployed { admin: admin(), guardian: guardian() },
                    ),
                ),
            ],
        );

    // Verify initialization
    assert_eq!(new_registry.registry.admin(), admin());
    assert_eq!(new_registry.registry.guardian(), guardian());
    assert_eq!(new_registry.registry.registry_count(), 0);
}

#[test]
fn test_add_registry() {
    let s = setup();
    let mut spy = spy_events();

    add_registry_as(s.r, admin(), CERTIFICATE_REGISTRY_ID, s.mock_valid);

    spy
        .assert_emitted(
            @array![
                (
                    s.r.address,
                    RootRegistry::Event::RegistryAdded(
                        RootRegistry::RegistryAdded {
                            registry_id: CERTIFICATE_REGISTRY_ID, registry_address: s.mock_valid,
                        },
                    ),
                ),
            ],
        );

    // Check that registry address was added
    assert_eq!(s.r.registry.registries(CERTIFICATE_REGISTRY_ID), s.mock_valid);
    // Check that counter was incremented
    assert_eq!(s.r.registry.registry_count(), 1);
}

#[test]
fn test_update_registry() {
    let s = setup();
    add_registry_as(s.r, admin(), CERTIFICATE_REGISTRY_ID, s.mock_valid);
    assert_eq!(s.r.registry.registry_count(), 1);

    let mut spy = spy_events();

    // Update to a different address
    update_registry_as(s.r, admin(), CERTIFICATE_REGISTRY_ID, s.mock_invalid);

    spy
        .assert_emitted(
            @array![
                (
                    s.r.address,
                    RootRegistry::Event::RegistryUpdated(
                        RootRegistry::RegistryUpdated {
                            registry_id: CERTIFICATE_REGISTRY_ID,
                            old_address: s.mock_valid,
                            new_address: s.mock_invalid,
                        },
                    ),
                ),
            ],
        );

    // Check that registry address was updated
    assert_eq!(s.r.registry.registries(CERTIFICATE_REGISTRY_ID), s.mock_invalid);
    // Check that counter remains the same when updating existing registry
    assert_eq!(s.r.registry.registry_count(), 1);
}

#[test]
fn test_remove_registry() {
    let s = setup();
    add_registry_as(s.r, admin(), CERTIFICATE_REGISTRY_ID, s.mock_valid);

    // Check that registry address was added
    assert_eq!(s.r.registry.registries(CERTIFICATE_REGISTRY_ID), s.mock_valid);
    // Verify counter was incremented
    assert_eq!(s.r.registry.registry_count(), 1);

    let mut spy = spy_events();

    // Admin removes registry
    remove_registry_as(s.r, admin(), CERTIFICATE_REGISTRY_ID);

    spy
        .assert_emitted(
            @array![
                (
                    s.r.address,
                    RootRegistry::Event::RegistryRemoved(
                        RootRegistry::RegistryRemoved {
                            registry_id: CERTIFICATE_REGISTRY_ID, registry_address: s.mock_valid,
                        },
                    ),
                ),
            ],
        );

    // Check that registry address was removed
    assert_eq!(s.r.registry.registries(CERTIFICATE_REGISTRY_ID), zero_address());
    // Check that counter was decremented
    assert_eq!(s.r.registry.registry_count(), 0);

    // isRootValid returns false for the removed registry, same as for a non-existent registry
    assert!(!s.r.registry.is_root_valid(CERTIFICATE_REGISTRY_ID, TEST_ROOT, START_TIMESTAMP));
}

#[test]
fn test_only_admin_can_add_registry() {
    let s = setup();
    prank(s.r, user());
    let result = s.r.safe.add_registry(CERTIFICATE_REGISTRY_ID, s.mock_valid);
    unprank(s.r);
    assert_reverted_with(result, Errors::ONLY_ADMIN);
}

#[test]
fn test_only_admin_can_update_registry() {
    let s = setup();
    add_registry_as(s.r, admin(), CERTIFICATE_REGISTRY_ID, s.mock_valid);

    prank(s.r, user());
    let result = s.r.safe.update_registry(CERTIFICATE_REGISTRY_ID, s.mock_invalid);
    unprank(s.r);
    assert_reverted_with(result, Errors::ONLY_ADMIN);
}

#[test]
fn test_only_admin_can_remove_registry() {
    let s = setup();
    add_registry_as(s.r, admin(), CERTIFICATE_REGISTRY_ID, s.mock_valid);

    prank(s.r, user());
    let result = s.r.safe.remove_registry(CERTIFICATE_REGISTRY_ID);
    unprank(s.r);
    assert_reverted_with(result, Errors::ONLY_ADMIN);
}

#[test]
fn test_is_root_valid() {
    let s = setup();
    add_registry_as(s.r, admin(), CERTIFICATE_REGISTRY_ID, s.mock_valid);

    // Check that root is valid
    assert!(s.r.registry.is_root_valid(CERTIFICATE_REGISTRY_ID, TEST_ROOT, START_TIMESTAMP));

    // Update registry to invalid mock
    update_registry_as(s.r, admin(), CERTIFICATE_REGISTRY_ID, s.mock_invalid);

    // Check that root is now invalid
    assert!(!s.r.registry.is_root_valid(CERTIFICATE_REGISTRY_ID, TEST_ROOT, START_TIMESTAMP));
}

#[test]
fn test_is_root_valid_with_non_existent_registry() {
    let s = setup();
    assert!(!s.r.registry.is_root_valid(NON_EXISTENT_REGISTRY_ID, TEST_ROOT, START_TIMESTAMP));
}

#[test]
fn test_is_root_valid_when_paused() {
    let s = setup();
    add_registry_as(s.r, admin(), CERTIFICATE_REGISTRY_ID, s.mock_valid);

    // Check that root is valid
    assert!(s.r.registry.is_root_valid(CERTIFICATE_REGISTRY_ID, TEST_ROOT, START_TIMESTAMP));

    // Pause the contract
    pause_as(s.r, guardian());

    // Check that root is now invalid
    assert!(!s.r.registry.is_root_valid(CERTIFICATE_REGISTRY_ID, TEST_ROOT, START_TIMESTAMP));
}

#[test]
fn test_transfer_admin() {
    let s = setup();

    // Admin transfers admin role
    prank(s.r, admin());
    s.r.registry.transfer_admin(user());
    unprank(s.r);

    // Check that admin was updated
    assert_eq!(s.r.registry.admin(), user());

    // New admin should be able to add registry
    add_registry_as(s.r, user(), CERTIFICATE_REGISTRY_ID, s.mock_valid);

    // Old admin should no longer be able to add registry
    prank(s.r, admin());
    let result = s.r.safe.add_registry(CIRCUIT_REGISTRY_ID, s.mock_valid);
    unprank(s.r);
    assert_reverted_with(result, Errors::ONLY_ADMIN);
}

#[test]
fn test_transfer_admin_round_trip() {
    let s = setup();

    // Admin (acting as initial deployer) transfers to multisig
    prank(s.r, admin());
    s.r.registry.transfer_admin(multisig());
    unprank(s.r);
    assert_eq!(s.r.registry.admin(), multisig());

    // Old admin can no longer act
    prank(s.r, admin());
    let result = s.r.safe.add_registry(CERTIFICATE_REGISTRY_ID, s.mock_valid);
    unprank(s.r);
    assert_reverted_with(result, Errors::ONLY_ADMIN);

    // Multisig can act
    add_registry_as(s.r, multisig(), CERTIFICATE_REGISTRY_ID, s.mock_valid);

    // Multisig transfers back to original admin
    prank(s.r, multisig());
    s.r.registry.transfer_admin(admin());
    unprank(s.r);
    assert_eq!(s.r.registry.admin(), admin());

    // Original admin can act again
    add_registry_as(s.r, admin(), CIRCUIT_REGISTRY_ID, s.mock_valid);

    // Multisig can no longer act
    prank(s.r, multisig());
    let result = s.r.safe.add_registry(ANOTHER_REGISTRY_ID, s.mock_valid);
    unprank(s.r);
    assert_reverted_with(result, Errors::ONLY_ADMIN);
}

#[test]
fn test_cannot_transfer_admin_to_zero_address() {
    let s = setup();
    prank(s.r, admin());
    let result = s.r.safe.transfer_admin(zero_address());
    unprank(s.r);
    assert_reverted_with(result, Errors::ADMIN_ZERO);
}

#[test]
fn test_only_admin_or_guardian_can_pause() {
    let s = setup();

    // Guardian can pause
    pause_as(s.r, guardian());
    assert!(s.r.registry.paused());

    // Guardian cannot unpause
    prank(s.r, guardian());
    let result = s.r.safe.unpause();
    unprank(s.r);
    assert_reverted_with(result, Errors::ONLY_ADMIN);

    // Admin can unpause
    unpause_as(s.r, admin());
    assert!(!s.r.registry.paused());

    // Admin can also pause
    pause_as(s.r, admin());
    assert!(s.r.registry.paused());

    // Admin can unpause again
    unpause_as(s.r, admin());
    assert!(!s.r.registry.paused());

    // User cannot pause
    prank(s.r, user());
    let result = s.r.safe.pause();
    unprank(s.r);
    assert_reverted_with(result, Errors::ONLY_ADMIN_OR_GUARDIAN);
}

#[test]
fn test_set_guardian() {
    let s = setup();

    // User cannot pause
    prank(s.r, user());
    let result = s.r.safe.pause();
    unprank(s.r);
    assert_reverted_with(result, Errors::ONLY_ADMIN_OR_GUARDIAN);

    // Admin sets guardian role to user
    prank(s.r, admin());
    s.r.registry.set_guardian(user());
    unprank(s.r);

    // Check that guardian was updated
    assert_eq!(s.r.registry.guardian(), user());

    // New guardian should be able to pause
    pause_as(s.r, user());
    assert!(s.r.registry.paused());

    // Old guardian should no longer be able to pause
    prank(s.r, guardian());
    let result = s.r.safe.pause();
    unprank(s.r);
    assert_reverted_with(result, Errors::ONLY_ADMIN_OR_GUARDIAN);
}

#[test]
fn test_can_set_guardian_to_zero_address() {
    let s = setup();

    // Verify guardian is set initially
    assert_eq!(s.r.registry.guardian(), guardian());

    let mut spy = spy_events();

    // Admin sets guardian role to zero address (removing the role)
    prank(s.r, admin());
    s.r.registry.set_guardian(zero_address());
    unprank(s.r);

    spy
        .assert_emitted(
            @array![
                (
                    s.r.address,
                    RootRegistry::Event::GuardianUpdated(
                        RootRegistry::GuardianUpdated {
                            old_guardian: guardian(), new_guardian: zero_address(),
                        },
                    ),
                ),
            ],
        );

    // Check that guardian was updated to zero
    assert_eq!(s.r.registry.guardian(), zero_address());
}

#[test]
fn test_only_admin_can_set_guardian() {
    let s = setup();

    // User tries to set guardian
    prank(s.r, user());
    let result = s.r.safe.set_guardian(user());
    unprank(s.r);
    assert_reverted_with(result, Errors::ONLY_ADMIN);

    // Guardian tries to set guardian
    prank(s.r, guardian());
    let result = s.r.safe.set_guardian(user());
    unprank(s.r);
    assert_reverted_with(result, Errors::ONLY_ADMIN);
}

#[test]
fn test_guardian_cannot_add_registry() {
    let s = setup();
    prank(s.r, guardian());
    let result = s.r.safe.add_registry(CERTIFICATE_REGISTRY_ID, s.mock_valid);
    unprank(s.r);
    assert_reverted_with(result, Errors::ONLY_ADMIN);
}

#[test]
fn test_guardian_cannot_update_registry() {
    let s = setup();
    add_registry_as(s.r, admin(), CERTIFICATE_REGISTRY_ID, s.mock_valid);

    prank(s.r, guardian());
    let result = s.r.safe.update_registry(CERTIFICATE_REGISTRY_ID, s.mock_invalid);
    unprank(s.r);
    assert_reverted_with(result, Errors::ONLY_ADMIN);
}

#[test]
fn test_guardian_cannot_transfer_admin() {
    let s = setup();
    prank(s.r, guardian());
    let result = s.r.safe.transfer_admin(user());
    unprank(s.r);
    assert_reverted_with(result, Errors::ONLY_ADMIN);
}

#[test]
fn test_multiple_registries() {
    let s = setup();

    // Set up multiple registries (vm.startPrank(admin) .. vm.stopPrank())
    prank(s.r, admin());
    s.r.registry.add_registry(CERTIFICATE_REGISTRY_ID, s.mock_valid);
    s.r.registry.add_registry(CIRCUIT_REGISTRY_ID, s.mock_invalid);
    unprank(s.r);

    // Check that counter is 2
    assert_eq!(s.r.registry.registry_count(), 2);

    // Check that roots are valid/invalid as expected
    assert!(s.r.registry.is_root_valid(CERTIFICATE_REGISTRY_ID, TEST_ROOT, START_TIMESTAMP));
    assert!(!s.r.registry.is_root_valid(CIRCUIT_REGISTRY_ID, TEST_ROOT, START_TIMESTAMP));

    // Update mockInvalidRegistry to return valid
    IMockRegistryDispatcher { contract_address: s.mock_invalid }.set_should_return_valid(true);

    // Check that roots are now both valid
    assert!(s.r.registry.is_root_valid(CERTIFICATE_REGISTRY_ID, TEST_ROOT, START_TIMESTAMP));
    assert!(s.r.registry.is_root_valid(CIRCUIT_REGISTRY_ID, TEST_ROOT, START_TIMESTAMP));
}

#[test]
fn test_deploy_with_zero_guardian() {
    let registry_with_no_guardian = deploy_root_registry(admin(), zero_address());

    // Verify guardian is zero
    assert_eq!(registry_with_no_guardian.registry.guardian(), zero_address());

    // Verify admin is set correctly
    assert_eq!(registry_with_no_guardian.registry.admin(), admin());
}

#[test]
fn test_registry_counter() {
    let s = setup();

    // Initially, counter should be 0
    assert_eq!(s.r.registry.registry_count(), 0);

    // Add first registry
    add_registry_as(s.r, admin(), CERTIFICATE_REGISTRY_ID, s.mock_valid);
    assert_eq!(s.r.registry.registry_count(), 1);

    // Add second registry
    add_registry_as(s.r, admin(), CIRCUIT_REGISTRY_ID, s.mock_invalid);
    assert_eq!(s.r.registry.registry_count(), 2);

    // Update existing registry (counter should not change)
    update_registry_as(s.r, admin(), CERTIFICATE_REGISTRY_ID, s.mock_invalid);
    assert_eq!(s.r.registry.registry_count(), 2);

    // Remove one registry
    remove_registry_as(s.r, admin(), CERTIFICATE_REGISTRY_ID);
    assert_eq!(s.r.registry.registry_count(), 1);

    // Remove second registry
    remove_registry_as(s.r, admin(), CIRCUIT_REGISTRY_ID);
    assert_eq!(s.r.registry.registry_count(), 0);
}

#[test]
fn test_cannot_add_existing_registry() {
    let s = setup();
    add_registry_as(s.r, admin(), CERTIFICATE_REGISTRY_ID, s.mock_valid);

    // Try to add the same registry again
    prank(s.r, admin());
    let result = s.r.safe.add_registry(CERTIFICATE_REGISTRY_ID, s.mock_invalid);
    unprank(s.r);
    assert_reverted_with(result, Errors::REGISTRY_EXISTS);
}

#[test]
fn test_cannot_update_non_existent_registry() {
    let s = setup();
    prank(s.r, admin());
    let result = s.r.safe.update_registry(CERTIFICATE_REGISTRY_ID, s.mock_valid);
    unprank(s.r);
    assert_reverted_with(result, Errors::REGISTRY_MISSING);
}

#[test]
fn test_cannot_delete_non_existent_registry() {
    let s = setup();
    prank(s.r, admin());
    let result = s.r.safe.remove_registry(CERTIFICATE_REGISTRY_ID);
    unprank(s.r);
    assert_reverted_with(result, Errors::REGISTRY_MISSING);
}

#[test]
fn test_cannot_add_zero_address() {
    let s = setup();
    prank(s.r, admin());
    let result = s.r.safe.add_registry(CERTIFICATE_REGISTRY_ID, zero_address());
    unprank(s.r);
    assert_reverted_with(result, Errors::REGISTRY_ZERO);
}

#[test]
fn test_cannot_update_to_zero_address() {
    let s = setup();
    add_registry_as(s.r, admin(), CERTIFICATE_REGISTRY_ID, s.mock_valid);

    prank(s.r, admin());
    let result = s.r.safe.update_registry(CERTIFICATE_REGISTRY_ID, zero_address());
    unprank(s.r);
    assert_reverted_with(result, Errors::REGISTRY_ZERO);
}

#[test]
fn test_only_admin_can_unpause() {
    let s = setup();

    // Admin pauses the contract
    pause_as(s.r, admin());
    assert!(s.r.registry.paused());

    // User cannot unpause
    prank(s.r, user());
    let result = s.r.safe.unpause();
    unprank(s.r);
    assert_reverted_with(result, Errors::ONLY_ADMIN);

    // Guardian cannot unpause
    prank(s.r, guardian());
    let result = s.r.safe.unpause();
    unprank(s.r);
    assert_reverted_with(result, Errors::ONLY_ADMIN);

    // Contract should still be paused
    assert!(s.r.registry.paused());

    // Only admin can unpause
    unpause_as(s.r, admin());
    assert!(!s.r.registry.paused());
}

#[test]
fn test_update_config() {
    let s = setup();

    // Initially, config should be zero
    assert_eq!(s.r.registry.config(TEST_CONFIG_KEY), 0);

    let mut spy = spy_events();

    // Admin updates config
    update_config_as(s.r, admin(), TEST_CONFIG_KEY, TEST_CONFIG_VALUE);

    spy
        .assert_emitted(
            @array![
                (
                    s.r.address,
                    RootRegistry::Event::ConfigUpdated(
                        RootRegistry::ConfigUpdated {
                            key: TEST_CONFIG_KEY, old_value: 0, new_value: TEST_CONFIG_VALUE,
                        },
                    ),
                ),
            ],
        );

    // Check that config was updated
    assert_eq!(s.r.registry.config(TEST_CONFIG_KEY), TEST_CONFIG_VALUE);
}

#[test]
fn test_update_config_multiple_times() {
    let s = setup();

    // Admin updates config first time
    update_config_as(s.r, admin(), TEST_CONFIG_KEY, TEST_CONFIG_VALUE_1);
    assert_eq!(s.r.registry.config(TEST_CONFIG_KEY), TEST_CONFIG_VALUE_1);

    let mut spy = spy_events();

    // Admin updates config second time
    update_config_as(s.r, admin(), TEST_CONFIG_KEY, TEST_CONFIG_VALUE_2);

    // ConfigUpdated carries the old value
    spy
        .assert_emitted(
            @array![
                (
                    s.r.address,
                    RootRegistry::Event::ConfigUpdated(
                        RootRegistry::ConfigUpdated {
                            key: TEST_CONFIG_KEY,
                            old_value: TEST_CONFIG_VALUE_1,
                            new_value: TEST_CONFIG_VALUE_2,
                        },
                    ),
                ),
            ],
        );
    assert_eq!(s.r.registry.config(TEST_CONFIG_KEY), TEST_CONFIG_VALUE_2);
}

#[test]
fn test_only_admin_can_update_config() {
    let s = setup();

    // User tries to update config
    prank(s.r, user());
    let result = s.r.safe.update_config(TEST_CONFIG_KEY, TEST_CONFIG_VALUE);
    unprank(s.r);
    assert_reverted_with(result, Errors::ONLY_ADMIN);

    // Guardian tries to update config
    prank(s.r, guardian());
    let result = s.r.safe.update_config(TEST_CONFIG_KEY, TEST_CONFIG_VALUE);
    unprank(s.r);
    assert_reverted_with(result, Errors::ONLY_ADMIN);
}

#[test]
fn test_multiple_config_keys() {
    let s = setup();

    // Admin updates multiple config keys (vm.startPrank(admin) .. vm.stopPrank())
    prank(s.r, admin());
    s.r.registry.update_config(TEST_CONFIG_KEY_1, TEST_CONFIG_VALUE_1);
    s.r.registry.update_config(TEST_CONFIG_KEY_2, TEST_CONFIG_VALUE_2);
    unprank(s.r);

    // Check that both configs were updated independently
    assert_eq!(s.r.registry.config(TEST_CONFIG_KEY_1), TEST_CONFIG_VALUE_1);
    assert_eq!(s.r.registry.config(TEST_CONFIG_KEY_2), TEST_CONFIG_VALUE_2);
}

// =============================================================================================
// Added: RootRegistry in front of a real RegistryInstance, latest_root, and difference 2
// =============================================================================================

fn instance_admin() -> ContractAddress {
    'instance_admin'.try_into().unwrap()
}
fn instance_oracle() -> ContractAddress {
    'instance_oracle'.try_into().unwrap()
}

#[test]
fn test_latest_root() {
    let s = setup();

    // Non-existent registry: zero
    assert_eq!(s.r.registry.latest_root(CERTIFICATE_REGISTRY_ID), 0);

    // MockRegistry.latestRoot() returns keccak256("test-root")
    add_registry_as(s.r, admin(), CERTIFICATE_REGISTRY_ID, s.mock_valid);
    assert_eq!(s.r.registry.latest_root(CERTIFICATE_REGISTRY_ID), TEST_ROOT);

    // Removed registry: zero again
    remove_registry_as(s.r, admin(), CERTIFICATE_REGISTRY_ID);
    assert_eq!(s.r.registry.latest_root(CERTIFICATE_REGISTRY_ID), 0);
}

#[test]
fn test_with_real_registry_instance() {
    let s = setup();
    let instance = deploy_instance(
        instance_admin(),
        instance_oracle(),
        zero_address(),
        DEFAULT_TREE_HEIGHT,
        RootValidationMode::LatestOnly,
        DEFAULT_VALIDITY_WINDOW,
    );
    add_registry_as(s.r, admin(), CERTIFICATE_REGISTRY_ID, instance.address);

    // No root yet
    assert_eq!(s.r.registry.latest_root(CERTIFICATE_REGISTRY_ID), 0);
    assert!(!s.r.registry.is_root_valid(CERTIFICATE_REGISTRY_ID, TEST_ROOT_1, START_TIMESTAMP));

    start_cheat_caller_address(instance.address, instance_oracle());
    instance.registry.update_root(TEST_ROOT_1, 0, START_TIMESTAMP, 100, TEST_IPFS_CID_1);
    stop_cheat_caller_address(instance.address);

    assert_eq!(s.r.registry.latest_root(CERTIFICATE_REGISTRY_ID), TEST_ROOT_1);
    assert!(s.r.registry.is_root_valid(CERTIFICATE_REGISTRY_ID, TEST_ROOT_1, START_TIMESTAMP));

    // Pausing the instance makes it invalid through the root registry too
    start_cheat_caller_address(instance.address, instance_admin());
    instance.registry.pause();
    stop_cheat_caller_address(instance.address);
    assert!(!s.r.registry.is_root_valid(CERTIFICATE_REGISTRY_ID, TEST_ROOT_1, START_TIMESTAMP));
    // latestRoot ignores pause in Solidity too
    assert_eq!(s.r.registry.latest_root(CERTIFICATE_REGISTRY_ID), TEST_ROOT_1);
}

/// Difference 2: with the guardian unset (zero), a zero caller cannot pause.
#[test]
fn test_zero_guardian_never_matches_caller() {
    let r = deploy_root_registry(admin(), zero_address());
    prank(r, zero_address());
    let result = r.safe.pause();
    unprank(r);
    assert_reverted_with(result, Errors::ONLY_ADMIN_OR_GUARDIAN);
    assert!(!r.registry.paused());
}
