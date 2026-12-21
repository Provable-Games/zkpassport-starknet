// SPDX-License-Identifier: Apache-2.0
// Ported from ZKPassport's code (Copyright © 2026 ZKPassport, Apache-2.0) and changed for
// Starknet. See NOTICE.

//! Cairo port of ZKPassport's EVM `RootRegistry` (registry-contracts/src/RootRegistry.sol).
//!
//! Maps a registry id (1 = certificates, 2 = circuits, 3 = sanctions, ...) to its
//! `RegistryInstance`. Verifiers only talk to this contract. Same behaviour as the Solidity
//! contract; the EVM version wraps the instance calls in try/catch, which Starknet cannot do,
//! so here `RegistryInstance` is written never to fail on these two reads.

#[starknet::contract]
pub mod RootRegistry {
    use core::num::traits::Zero;
    use starknet::storage::{
        Map, StorageMapReadAccess, StorageMapWriteAccess, StoragePointerReadAccess,
        StoragePointerWriteAccess,
    };
    use starknet::{ContractAddress, get_caller_address};
    use crate::interfaces::{
        IRegistryInstanceDispatcher, IRegistryInstanceDispatcherTrait, IRootRegistry,
    };

    pub mod Errors {
        pub const ADMIN_ZERO: felt252 = 'Admin cannot be zero address';
        pub const ONLY_ADMIN: felt252 = 'Not authorized: admin only';
        pub const ONLY_ADMIN_OR_GUARDIAN: felt252 = 'Not authorized: admin/guardian';
        pub const REGISTRY_ZERO: felt252 = 'Registry address cannot be zero';
        pub const REGISTRY_EXISTS: felt252 = 'Registry already exists';
        pub const REGISTRY_MISSING: felt252 = 'Registry does not exist';
    }

    #[storage]
    struct Storage {
        admin: ContractAddress,
        guardian: ContractAddress,
        paused: bool,
        registries: Map<u256, ContractAddress>,
        registry_count: u64,
        config: Map<u256, u256>,
    }

    #[event]
    #[derive(Drop, starknet::Event)]
    pub enum Event {
        RootRegistryDeployed: RootRegistryDeployed,
        AdminUpdated: AdminUpdated,
        GuardianUpdated: GuardianUpdated,
        RegistryAdded: RegistryAdded,
        RegistryUpdated: RegistryUpdated,
        RegistryRemoved: RegistryRemoved,
        PausedStatusChanged: PausedStatusChanged,
        ConfigUpdated: ConfigUpdated,
    }

    #[derive(Drop, PartialEq, Debug, starknet::Event)]
    pub struct RootRegistryDeployed {
        #[key]
        pub admin: ContractAddress,
        #[key]
        pub guardian: ContractAddress,
    }

    #[derive(Drop, PartialEq, Debug, starknet::Event)]
    pub struct AdminUpdated {
        #[key]
        pub old_admin: ContractAddress,
        #[key]
        pub new_admin: ContractAddress,
    }

    #[derive(Drop, PartialEq, Debug, starknet::Event)]
    pub struct GuardianUpdated {
        #[key]
        pub old_guardian: ContractAddress,
        #[key]
        pub new_guardian: ContractAddress,
    }

    #[derive(Drop, PartialEq, Debug, starknet::Event)]
    pub struct RegistryAdded {
        #[key]
        pub registry_id: u256,
        #[key]
        pub registry_address: ContractAddress,
    }

    #[derive(Drop, PartialEq, Debug, starknet::Event)]
    pub struct RegistryUpdated {
        #[key]
        pub registry_id: u256,
        #[key]
        pub old_address: ContractAddress,
        #[key]
        pub new_address: ContractAddress,
    }

    #[derive(Drop, PartialEq, Debug, starknet::Event)]
    pub struct RegistryRemoved {
        #[key]
        pub registry_id: u256,
        #[key]
        pub registry_address: ContractAddress,
    }

    #[derive(Drop, PartialEq, Debug, starknet::Event)]
    pub struct PausedStatusChanged {
        pub paused: bool,
    }

    #[derive(Drop, PartialEq, Debug, starknet::Event)]
    pub struct ConfigUpdated {
        #[key]
        pub key: u256,
        pub old_value: u256,
        pub new_value: u256,
    }

    #[constructor]
    fn constructor(ref self: ContractState, admin: ContractAddress, guardian: ContractAddress) {
        assert(admin.is_non_zero(), Errors::ADMIN_ZERO);
        self.admin.write(admin);
        self.guardian.write(guardian);
        self.emit(RootRegistryDeployed { admin, guardian });
    }

    #[abi(embed_v0)]
    impl RootRegistryImpl of IRootRegistry<ContractState> {
        /// The latest root of a registry, or 0 if the registry does not exist.
        fn latest_root(self: @ContractState, registry_id: u256) -> u256 {
            let instance = self.registries.read(registry_id);
            if instance.is_zero() {
                return 0;
            }
            IRegistryInstanceDispatcher { contract_address: instance }.latest_root()
        }

        /// Whether `root` is valid for a registry at `timestamp` (how depends on the
        /// registry's validation mode). False when this registry or the instance is paused.
        fn is_root_valid(
            self: @ContractState, registry_id: u256, root: u256, timestamp: u64,
        ) -> bool {
            if self.paused.read() {
                return false;
            }
            let instance = self.registries.read(registry_id);
            if instance.is_zero() {
                return false;
            }
            IRegistryInstanceDispatcher { contract_address: instance }
                .is_root_valid(root, timestamp)
        }

        fn registries(self: @ContractState, registry_id: u256) -> ContractAddress {
            self.registries.read(registry_id)
        }

        fn registry_count(self: @ContractState) -> u64 {
            self.registry_count.read()
        }

        fn admin(self: @ContractState) -> ContractAddress {
            self.admin.read()
        }

        fn guardian(self: @ContractState) -> ContractAddress {
            self.guardian.read()
        }

        fn paused(self: @ContractState) -> bool {
            self.paused.read()
        }

        fn config(self: @ContractState, key: u256) -> u256 {
            self.config.read(key)
        }

        fn add_registry(
            ref self: ContractState, registry_id: u256, registry_address: ContractAddress,
        ) {
            self.assert_only_admin();
            assert(registry_address.is_non_zero(), Errors::REGISTRY_ZERO);
            assert(self.registries.read(registry_id).is_zero(), Errors::REGISTRY_EXISTS);
            self.registry_count.write(self.registry_count.read() + 1);
            self.registries.write(registry_id, registry_address);
            self.emit(RegistryAdded { registry_id, registry_address });
        }

        fn update_registry(
            ref self: ContractState, registry_id: u256, new_address: ContractAddress,
        ) {
            self.assert_only_admin();
            assert(new_address.is_non_zero(), Errors::REGISTRY_ZERO);
            let old_address = self.registries.read(registry_id);
            assert(old_address.is_non_zero(), Errors::REGISTRY_MISSING);
            self.registries.write(registry_id, new_address);
            self.emit(RegistryUpdated { registry_id, old_address, new_address });
        }

        fn remove_registry(ref self: ContractState, registry_id: u256) {
            self.assert_only_admin();
            let registry_address = self.registries.read(registry_id);
            assert(registry_address.is_non_zero(), Errors::REGISTRY_MISSING);
            self.registry_count.write(self.registry_count.read() - 1);
            self.registries.write(registry_id, Zero::zero());
            self.emit(RegistryRemoved { registry_id, registry_address });
        }

        fn transfer_admin(ref self: ContractState, new_admin: ContractAddress) {
            self.assert_only_admin();
            assert(new_admin.is_non_zero(), Errors::ADMIN_ZERO);
            let old_admin = self.admin.read();
            self.admin.write(new_admin);
            self.emit(AdminUpdated { old_admin, new_admin });
        }

        fn set_guardian(ref self: ContractState, new_guardian: ContractAddress) {
            self.assert_only_admin();
            let old_guardian = self.guardian.read();
            self.guardian.write(new_guardian);
            self.emit(GuardianUpdated { old_guardian, new_guardian });
        }

        fn update_config(ref self: ContractState, key: u256, value: u256) {
            self.assert_only_admin();
            let old_value = self.config.read(key);
            self.config.write(key, value);
            self.emit(ConfigUpdated { key, old_value, new_value: value });
        }

        fn unpause(ref self: ContractState) {
            self.assert_only_admin();
            self.paused.write(false);
            self.emit(PausedStatusChanged { paused: false });
        }

        fn pause(ref self: ContractState) {
            let caller = get_caller_address();
            let guardian = self.guardian.read();
            assert(
                caller == self.admin.read() || (guardian.is_non_zero() && caller == guardian),
                Errors::ONLY_ADMIN_OR_GUARDIAN,
            );
            self.paused.write(true);
            self.emit(PausedStatusChanged { paused: true });
        }
    }

    #[generate_trait]
    impl InternalImpl of InternalTrait {
        fn assert_only_admin(self: @ContractState) {
            assert(get_caller_address() == self.admin.read(), Errors::ONLY_ADMIN);
        }
    }
}
