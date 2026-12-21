// SPDX-License-Identifier: Apache-2.0
// Ported from ZKPassport's code (Copyright © 2026 ZKPassport, Apache-2.0) and changed for
// Starknet. See NOTICE.

//! Cairo port of ZKPassport's EVM `RegistryInstance` (registry-contracts/src/RegistryInstance.sol).
//!
//! One instance holds the history of one Merkle root (certificates, circuits, sanctions, ...).
//! ZKPassport's oracle posts each new root; verifiers ask `is_root_valid(root, timestamp)` with
//! the proof's own timestamp. Behaviour matches the Solidity contract line for line, with two
//! deliberate differences, both noted where they happen:
//! - `bytes32` -> `u256` and timestamps / counts -> `u64`.
//! - In `ValidWithinWindow` mode, a `timestamp` smaller than the window makes Solidity revert on
//!   underflow, which the EVM `RootRegistry` turns into `false` with try/catch. Starknet cannot
//!   catch a failed call, so this contract returns `false` directly, which is what verifiers
//!   see on EVM.

#[starknet::contract]
pub mod RegistryInstance {
    use core::num::traits::Zero;
    use starknet::storage::{
        Map, StorageMapReadAccess, StorageMapWriteAccess, StoragePathEntry,
        StoragePointerReadAccess, StoragePointerWriteAccess,
    };
    use starknet::{ContractAddress, get_caller_address};
    use crate::interfaces::IRegistryInstance;
    use crate::types::{HistoricalRoot, RootInput, RootValidationMode};

    pub mod Errors {
        pub const ADMIN_ZERO: felt252 = 'Admin cannot be zero address';
        pub const ORACLE_ZERO: felt252 = 'Oracle cannot be zero address';
        pub const ONLY_ADMIN: felt252 = 'Not authorized: admin only';
        pub const ONLY_ORACLE: felt252 = 'Not authorized: oracle only';
        pub const ONLY_ADMIN_OR_ORACLE: felt252 = 'Not authorized: admin/oracle';
        pub const ONLY_ADMIN_OR_GUARDIAN: felt252 = 'Not authorized: admin/guardian';
        pub const PAUSED: felt252 = 'Contract is paused';
        pub const ROOT_ZERO: felt252 = 'Root cannot be zero';
        pub const ROOT_EXISTS: felt252 = 'Root already exists';
        pub const ROOT_MISSING: felt252 = 'Root does not exist';
        pub const LEAVES_ZERO: felt252 = 'Leaves count must be > 0';
        pub const CURRENT_ROOT_MISMATCH: felt252 = 'Current root mismatch';
        pub const TIMESTAMP_NOT_AFTER: felt252 = 'Timestamp not after validFrom';
        pub const EMPTY_BATCH: felt252 = 'Empty roots array';
        pub const FIRST_NOT_AFTER_LATEST: felt252 = 'First root not after latest';
        pub const NOT_AFTER_PREVIOUS: felt252 = 'Root not after previous validTo';
        pub const VALID_TO_ZERO: felt252 = 'validTo zero before last root';
        pub const VALID_TO_BEFORE_FROM: felt252 = 'validTo must be >= validFrom';
    }

    #[storage]
    struct Storage {
        admin: ContractAddress,
        oracle: ContractAddress,
        guardian: ContractAddress,
        paused: bool,
        root_count: u64,
        tree_height: u32,
        latest_root: u256,
        root_validation_mode: RootValidationMode,
        validity_window_secs: u64,
        historical_roots: Map<u256, HistoricalRoot>,
        root_by_index: Map<u64, u256>,
        index_by_root: Map<u256, u64>,
        config: Map<u256, u256>,
    }

    #[event]
    #[derive(Drop, starknet::Event)]
    pub enum Event {
        RegistryDeployed: RegistryDeployed,
        AdminUpdated: AdminUpdated,
        OracleUpdated: OracleUpdated,
        GuardianUpdated: GuardianUpdated,
        RootUpdated: RootUpdated,
        RootRevocationStatusChanged: RootRevocationStatusChanged,
        RootValidationModeChanged: RootValidationModeChanged,
        ValidityWindowChanged: ValidityWindowChanged,
        PausedStatusChanged: PausedStatusChanged,
    }

    #[derive(Drop, PartialEq, Debug, starknet::Event)]
    pub struct RegistryDeployed {
        #[key]
        pub admin: ContractAddress,
        #[key]
        pub oracle: ContractAddress,
        #[key]
        pub guardian: ContractAddress,
        pub tree_height: u32,
        pub root_validation_mode: RootValidationMode,
        pub validity_window_secs: u64,
    }

    #[derive(Drop, PartialEq, Debug, starknet::Event)]
    pub struct AdminUpdated {
        #[key]
        pub old_admin: ContractAddress,
        #[key]
        pub new_admin: ContractAddress,
    }

    #[derive(Drop, PartialEq, Debug, starknet::Event)]
    pub struct OracleUpdated {
        #[key]
        pub old_oracle: ContractAddress,
        #[key]
        pub new_oracle: ContractAddress,
    }

    #[derive(Drop, PartialEq, Debug, starknet::Event)]
    pub struct GuardianUpdated {
        #[key]
        pub old_guardian: ContractAddress,
        #[key]
        pub new_guardian: ContractAddress,
    }

    #[derive(Drop, PartialEq, Debug, starknet::Event)]
    pub struct RootUpdated {
        #[key]
        pub old_root: u256,
        #[key]
        pub new_root: u256,
        #[key]
        pub root_index: u64,
        pub valid_from: u64,
        pub leaves: u64,
    }

    #[derive(Drop, PartialEq, Debug, starknet::Event)]
    pub struct RootRevocationStatusChanged {
        #[key]
        pub root: u256,
        pub revoked: bool,
    }

    #[derive(Drop, PartialEq, Debug, starknet::Event)]
    pub struct RootValidationModeChanged {
        #[key]
        pub old_mode: RootValidationMode,
        #[key]
        pub new_mode: RootValidationMode,
    }

    #[derive(Drop, PartialEq, Debug, starknet::Event)]
    pub struct ValidityWindowChanged {
        pub old_window_secs: u64,
        pub new_window_secs: u64,
    }

    #[derive(Drop, PartialEq, Debug, starknet::Event)]
    pub struct PausedStatusChanged {
        pub paused: bool,
    }

    #[constructor]
    fn constructor(
        ref self: ContractState,
        admin: ContractAddress,
        oracle: ContractAddress,
        guardian: ContractAddress,
        tree_height: u32,
        root_validation_mode: RootValidationMode,
        validity_window_secs: u64,
    ) {
        assert(admin.is_non_zero(), Errors::ADMIN_ZERO);
        assert(oracle.is_non_zero(), Errors::ORACLE_ZERO);
        self.admin.write(admin);
        self.oracle.write(oracle);
        self.guardian.write(guardian);
        self.tree_height.write(tree_height);
        self.root_validation_mode.write(root_validation_mode);
        self.validity_window_secs.write(validity_window_secs);
        self
            .emit(
                RegistryDeployed {
                    admin,
                    oracle,
                    guardian,
                    tree_height,
                    root_validation_mode,
                    validity_window_secs,
                },
            );
    }

    #[abi(embed_v0)]
    impl RegistryInstanceImpl of IRegistryInstance<ContractState> {
        fn latest_root(self: @ContractState) -> u256 {
            self.latest_root.read()
        }

        fn historical_roots(self: @ContractState, root: u256) -> HistoricalRoot {
            self.historical_roots.read(root)
        }

        fn root_count(self: @ContractState) -> u64 {
            self.root_count.read()
        }

        fn root_by_index(self: @ContractState, index: u64) -> u256 {
            self.root_by_index.read(index)
        }

        fn index_by_root(self: @ContractState, root: u256) -> u64 {
            self.index_by_root.read(root)
        }

        fn root_validation_mode(self: @ContractState) -> RootValidationMode {
            self.root_validation_mode.read()
        }

        fn is_root_valid(self: @ContractState, root: u256, timestamp: u64) -> bool {
            if self.paused.read() {
                return false;
            }
            // Root doesn't exist
            if self.index_by_root.read(root) == 0 {
                return false;
            }
            // Read single fields, not the whole HistoricalRoot (12 slots with cid and metadata).
            let data = self.historical_roots.entry(root);
            let latest = self.latest_root.read();
            match self.root_validation_mode.read() {
                RootValidationMode::LatestOnly => latest == root && !data.revoked.read(),
                RootValidationMode::LatestAndPrevious => {
                    if latest == root {
                        return !data.revoked.read();
                    }
                    let count = self.root_count.read();
                    if count >= 2 {
                        return self.root_by_index.read(count - 1) == root && !data.revoked.read();
                    }
                    false
                },
                RootValidationMode::ValidAtTimestamp => {
                    let valid_to = data.valid_to.read();
                    timestamp >= data.valid_from.read()
                        && (valid_to == 0 || timestamp <= valid_to)
                        && !data.revoked.read()
                },
                RootValidationMode::ValidWithinWindow => {
                    if latest == root {
                        return !data.revoked.read();
                    }
                    if data.revoked.read() {
                        return false;
                    }
                    // Solidity reverts on this underflow and RootRegistry's try/catch returns
                    // false; see the module comment.
                    let window = self.validity_window_secs.read();
                    if timestamp < window {
                        return false;
                    }
                    let window_start = timestamp - window;
                    let valid_to = data.valid_to.read();
                    data.valid_from.read() <= timestamp
                        && (valid_to == 0 || valid_to >= window_start)
                },
            }
        }

        fn is_root_valid_at_timestamp(self: @ContractState, root: u256, timestamp: u64) -> bool {
            if self.paused.read() {
                return false;
            }
            if self.index_by_root.read(root) == 0 {
                return false;
            }
            let data = self.historical_roots.entry(root);
            let valid_to = data.valid_to.read();
            let within_valid_period = timestamp >= data.valid_from.read()
                && (valid_to == 0 || timestamp <= valid_to);
            !data.revoked.read() && within_valid_period
        }

        fn is_root_revoked(self: @ContractState, root: u256) -> bool {
            if self.index_by_root.read(root) == 0 {
                return false;
            }
            self.historical_roots.entry(root).revoked.read()
        }

        fn admin(self: @ContractState) -> ContractAddress {
            self.admin.read()
        }

        fn oracle(self: @ContractState) -> ContractAddress {
            self.oracle.read()
        }

        fn guardian(self: @ContractState) -> ContractAddress {
            self.guardian.read()
        }

        fn paused(self: @ContractState) -> bool {
            self.paused.read()
        }

        fn tree_height(self: @ContractState) -> u32 {
            self.tree_height.read()
        }

        fn validity_window_secs(self: @ContractState) -> u64 {
            self.validity_window_secs.read()
        }

        fn config(self: @ContractState, key: u256) -> u256 {
            self.config.read(key)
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
            self.assert_only_oracle();
            self.assert_not_paused();
            assert(new_root != 0, Errors::ROOT_ZERO);
            assert(self.index_by_root.read(new_root) == 0, Errors::ROOT_EXISTS);
            assert(leaves > 0, Errors::LEAVES_ZERO);
            let old_root = self.latest_root.read();
            assert(current_root == old_root, Errors::CURRENT_ROOT_MISMATCH);

            let index = self.root_count.read() + 1;
            self.root_count.write(index);
            self.root_by_index.write(index, new_root);
            self.index_by_root.write(new_root, index);

            if old_root != 0 {
                let mut old_data = self.historical_roots.read(old_root);
                assert(timestamp > old_data.valid_from, Errors::TIMESTAMP_NOT_AFTER);
                old_data.valid_to = timestamp - 1;
                self.historical_roots.write(old_root, old_data);
            }

            self
                .historical_roots
                .write(
                    new_root,
                    HistoricalRoot {
                        valid_from: timestamp,
                        valid_to: 0, // Special case for the latest root
                        revoked: false,
                        leaves,
                        cid,
                        metadata1,
                        metadata2,
                        metadata3,
                    },
                );
            self.latest_root.write(new_root);
            self
                .emit(
                    RootUpdated {
                        old_root, new_root, root_index: index, valid_from: timestamp, leaves,
                    },
                );
        }

        fn update_root(
            ref self: ContractState,
            new_root: u256,
            current_root: u256,
            timestamp: u64,
            leaves: u64,
            cid: u256,
        ) {
            self.update_root_with_metadata(new_root, current_root, timestamp, leaves, cid, 0, 0, 0);
        }

        fn batch_update_roots(ref self: ContractState, roots: Span<RootInput>) {
            self.assert_only_oracle();
            self.assert_not_paused();
            assert(roots.len() > 0, Errors::EMPTY_BATCH);

            let latest = self.latest_root.read();
            let mut previous_root = latest;
            let mut count = self.root_count.read();
            let last = roots.len() - 1;
            let mut i: u32 = 0;
            while i != roots.len() {
                let input = *roots.at(i);
                assert(input.root != 0, Errors::ROOT_ZERO);
                assert(self.index_by_root.read(input.root) == 0, Errors::ROOT_EXISTS);
                assert(input.leaves > 0, Errors::LEAVES_ZERO);

                // Chronological order: the first root must come after the current latest
                // root, every later root after the previous root's valid_to.
                if i == 0 {
                    if latest != 0 {
                        assert(
                            input.valid_from > self.historical_roots.read(latest).valid_from,
                            Errors::FIRST_NOT_AFTER_LATEST,
                        );
                    }
                } else {
                    assert(
                        input.valid_from > (*roots.at(i - 1)).valid_to, Errors::NOT_AFTER_PREVIOUS,
                    );
                }
                // valid_to may only be zero on the last root
                if i < last {
                    assert(input.valid_to != 0, Errors::VALID_TO_ZERO);
                    assert(input.valid_to >= input.valid_from, Errors::VALID_TO_BEFORE_FROM);
                }

                count += 1;
                self.root_by_index.write(count, input.root);
                self.index_by_root.write(input.root, count);
                self
                    .historical_roots
                    .write(
                        input.root,
                        HistoricalRoot {
                            valid_from: input.valid_from,
                            valid_to: input.valid_to,
                            revoked: input.revoked,
                            leaves: input.leaves,
                            cid: input.cid,
                            metadata1: input.metadata1,
                            metadata2: input.metadata2,
                            metadata3: input.metadata3,
                        },
                    );
                self
                    .emit(
                        RootUpdated {
                            old_root: previous_root,
                            new_root: input.root,
                            root_index: count,
                            valid_from: input.valid_from,
                            leaves: input.leaves,
                        },
                    );
                previous_root = input.root;
                i += 1;
            }
            self.root_count.write(count);

            // The last root becomes the latest; close the old latest root's validity just
            // before it (as the EVM contract does, using the last root's valid_from).
            let new_latest = (*roots.at(last)).root;
            if latest != 0 {
                let mut old_data = self.historical_roots.read(latest);
                old_data.valid_to = self.historical_roots.read(new_latest).valid_from - 1;
                self.historical_roots.write(latest, old_data);
            }
            self.latest_root.write(new_latest);
        }

        fn set_revocation_status(ref self: ContractState, root: u256, revoked: bool) {
            self.assert_only_admin_or_oracle();
            assert(root != 0, Errors::ROOT_ZERO);
            assert(self.index_by_root.read(root) != 0, Errors::ROOT_MISSING);
            let mut data = self.historical_roots.read(root);
            // Only emit if the status changes
            if data.revoked != revoked {
                data.revoked = revoked;
                self.historical_roots.write(root, data);
                self.emit(RootRevocationStatusChanged { root, revoked });
            }
        }

        fn set_root_validation_mode(ref self: ContractState, new_mode: RootValidationMode) {
            self.assert_only_admin_or_oracle();
            let old_mode = self.root_validation_mode.read();
            self.root_validation_mode.write(new_mode);
            self.emit(RootValidationModeChanged { old_mode, new_mode });
        }

        fn set_validity_window(ref self: ContractState, new_window_secs: u64) {
            self.assert_only_admin_or_oracle();
            let old_window_secs = self.validity_window_secs.read();
            self.validity_window_secs.write(new_window_secs);
            self.emit(ValidityWindowChanged { old_window_secs, new_window_secs });
        }

        fn transfer_admin(ref self: ContractState, new_admin: ContractAddress) {
            self.assert_only_admin();
            assert(new_admin.is_non_zero(), Errors::ADMIN_ZERO);
            let old_admin = self.admin.read();
            self.admin.write(new_admin);
            self.emit(AdminUpdated { old_admin, new_admin });
        }

        fn set_oracle(ref self: ContractState, new_oracle: ContractAddress) {
            self.assert_only_admin();
            assert(new_oracle.is_non_zero(), Errors::ORACLE_ZERO);
            let old_oracle = self.oracle.read();
            self.oracle.write(new_oracle);
            self.emit(OracleUpdated { old_oracle, new_oracle });
        }

        fn set_guardian(ref self: ContractState, new_guardian: ContractAddress) {
            self.assert_only_admin();
            let old_guardian = self.guardian.read();
            self.guardian.write(new_guardian);
            self.emit(GuardianUpdated { old_guardian, new_guardian });
        }

        fn unpause(ref self: ContractState) {
            self.assert_only_admin();
            self.paused.write(false);
            self.emit(PausedStatusChanged { paused: false });
        }

        fn pause(ref self: ContractState) {
            self.assert_only_admin_or_guardian();
            self.paused.write(true);
            self.emit(PausedStatusChanged { paused: true });
        }
    }

    #[generate_trait]
    impl InternalImpl of InternalTrait {
        fn assert_only_admin(self: @ContractState) {
            assert(get_caller_address() == self.admin.read(), Errors::ONLY_ADMIN);
        }

        fn assert_only_oracle(self: @ContractState) {
            assert(get_caller_address() == self.oracle.read(), Errors::ONLY_ORACLE);
        }

        fn assert_only_admin_or_oracle(self: @ContractState) {
            let caller = get_caller_address();
            assert(
                caller == self.admin.read() || caller == self.oracle.read(),
                Errors::ONLY_ADMIN_OR_ORACLE,
            );
        }

        fn assert_only_admin_or_guardian(self: @ContractState) {
            let caller = get_caller_address();
            let guardian = self.guardian.read();
            // The guardian may be unset (zero); a zero caller must never match it.
            assert(
                caller == self.admin.read() || (guardian.is_non_zero() && caller == guardian),
                Errors::ONLY_ADMIN_OR_GUARDIAN,
            );
        }

        fn assert_not_paused(self: @ContractState) {
            assert(!self.paused.read(), Errors::PAUSED);
        }
    }
}
