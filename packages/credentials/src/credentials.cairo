// SPDX-License-Identifier: Apache-2.0
// Ported from ZKPassport's code (Copyright © 2026 ZKPassport, Apache-2.0) and changed for
// Starknet. See NOTICE.

//! Cairo port of ZKPassport's EVM `ZKPassportCredentials`
//! (onchain-credentials/contracts/src/ZKPassportCredentials.sol).
//!
//! Soulbound ERC-1155 credential ledger: one token id per policy (token id = policy id). Proof
//! verification, policy interpretation and issuance judgment are delegated to an
//! `IPolicyEvaluator` pinned to each policy at creation.
//!
//! Same functions, state, events and errors as the Solidity contract, with snake_case names.
//! Where Cairo cannot behave identically:
//!
//! - Errors are felt252 short strings (`Errors`). The Solidity errors that carry an argument
//!   (`PolicyNotFound`, `PolicyAlreadyExists`, `PolicyRetired`, `SybilDetected`) panic with the
//!   error word followed by the Serde-encoded u256 argument, like `abi.encodeWithSelector`.
//! - The EVM ledger calls the evaluator with STATICCALL (`view`). Starknet has no static call,
//!   so an evaluator could call back into the ledger during `evaluate`/`validate_requirements`.
//!   Evaluators are chosen by the admin and pinned per policy, so this is a trust assumption on
//!   the evaluator rather than an enforced property.
//! - Storage is packed (see `types`): a policy's duration, retirement time and flags share one
//!   slot, and a wallet's `held_until` and `banned` share one slot. Getters are unchanged.
//! - Solidity mints when the raw ERC-1155 balance is 0 and burns when it is above 0. Here the
//!   previous `held_until` decides: the raw balance is 1 exactly when `held_until != 0`, since
//!   both change together and transfers are impossible. Same result, one storage read fewer.
//! - ERC-1155 comes from OpenZeppelin Cairo v4.0.1 (snake_case `IERC1155`, `ISRC5` instead of
//!   ERC-165, no camelCase entry points).

#[starknet::contract]
pub mod ZKPassportCredentials {
    use core::num::traits::Zero;
    use core::panic_with_felt252;
    use openzeppelin_interfaces::erc1155::{IERC1155, IERC1155MetadataURI};
    use openzeppelin_introspection::src5::SRC5Component;
    use openzeppelin_token::erc1155::ERC1155Component;
    use starknet::storage::{
        Map, StorageMapReadAccess, StorageMapWriteAccess, StoragePathEntry,
        StoragePointerReadAccess, StoragePointerWriteAccess,
    };
    use starknet::{ContractAddress, get_block_timestamp, get_caller_address};
    use crate::evaluator::{IPolicyEvaluatorDispatcher, IPolicyEvaluatorDispatcherTrait};
    use crate::interfaces::IZKPassportCredentials;
    use crate::logic::{
        MAX_CREDENTIAL_DURATION, compute_held_until, derive_policy_id, is_credential_live,
        is_valid_credential_duration, policy_scope,
    };
    use crate::types::{
        CredentialsPolicy, PolicyConfig, PolicyConfigStorePacking, WalletPolicyState,
        WalletPolicyStateStorePacking,
    };

    component!(path: ERC1155Component, storage: erc1155, event: ERC1155Event);
    component!(path: SRC5Component, storage: src5, event: SRC5Event);

    #[abi(embed_v0)]
    impl SRC5Impl = SRC5Component::SRC5Impl<ContractState>;
    impl ERC1155InternalImpl = ERC1155Component::InternalImpl<ContractState>;
    // Not embedded: the transfer entry points below delegate to it.
    impl ERC1155ComponentImpl = ERC1155Component::ERC1155Impl<ContractState>;

    /// Custom errors of the Solidity contract, without their `ZKPassportCredentials__` prefix.
    pub mod Errors {
        pub const POLICY_NOT_FOUND: felt252 = 'PolicyNotFound';
        pub const POLICY_ALREADY_EXISTS: felt252 = 'PolicyAlreadyExists';
        pub const INVALID_CREDENTIAL_DURATION: felt252 = 'InvalidCredentialDuration';
        pub const NOT_POLICY_OWNER: felt252 = 'NotPolicyOwner';
        pub const POLICY_RETIRED: felt252 = 'PolicyRetired';
        pub const SYBIL_DETECTED: felt252 = 'SybilDetected';
        pub const MISSING_NULLIFIER: felt252 = 'MissingNullifier';
        pub const TOKEN_IS_SOULBOUND: felt252 = 'TokenIsSoulbound';
        pub const NOT_BANNABLE: felt252 = 'NotBannable';
        pub const NOTHING_TO_RENOUNCE: felt252 = 'NothingToRenounce';
        pub const PAUSED: felt252 = 'Paused';
        pub const NOT_ISSUABLE_BY_OWNER: felt252 = 'NotIssuableByOwner';
        pub const NOT_EDITABLE: felt252 = 'NotEditable';
        pub const WALLET_BANNED: felt252 = 'WalletBanned';
        pub const NOT_BANNED: felt252 = 'NotBanned';
        pub const NOT_AUTHORIZED: felt252 = 'NotAuthorized';
        pub const ZERO_ADDRESS: felt252 = 'ZeroAddress';
        pub const NOT_OWNER_OR_ISSUER: felt252 = 'NotOwnerOrIssuer';
        pub const ALREADY_ISSUER: felt252 = 'AlreadyIssuer';
        pub const NOT_ISSUER: felt252 = 'NotIssuer';

        /// Panic data of an error with a u256 argument: the error word, then the argument.
        pub fn with_u256(error: felt252, value: u256) -> Array<felt252> {
            let mut data = array![error];
            value.serialize(ref data);
            data
        }

        pub fn policy_not_found(policy_id: u256) -> core::never {
            panic(with_u256(POLICY_NOT_FOUND, policy_id))
        }

        pub fn policy_already_exists(policy_id: u256) -> core::never {
            panic(with_u256(POLICY_ALREADY_EXISTS, policy_id))
        }

        pub fn policy_retired(policy_id: u256) -> core::never {
            panic(with_u256(POLICY_RETIRED, policy_id))
        }

        pub fn sybil_detected(nullifier: u256) -> core::never {
            panic(with_u256(SYBIL_DETECTED, nullifier))
        }
    }

    /// One policy. The Solidity `CredentialsPolicy` struct, with the fixed-size fields packed
    /// into `config` and the requirements stored as a length plus felts.
    #[starknet::storage_node]
    struct Policy {
        owner: ContractAddress,
        evaluator: ContractAddress,
        config: PolicyConfig,
        requirements_len: u32,
        requirements: Map<u32, felt252>,
        metadata_url: ByteArray,
    }

    #[storage]
    struct Storage {
        #[substorage(v0)]
        erc1155: ERC1155Component::Storage,
        #[substorage(v0)]
        src5: SRC5Component::Storage,
        domain: ByteArray,
        admin: ContractAddress,
        policy_evaluator: ContractAddress,
        paused: bool,
        policies: Map<u256, Policy>,
        /// `heldUntil` and `banned`, keyed by (wallet, policy id).
        wallet_states: Map<(ContractAddress, u256), WalletPolicyState>,
        /// `nullifierWallet`, keyed by (policy id, nullifier).
        nullifier_wallets: Map<(u256, u256), ContractAddress>,
        /// `isIssuer`, keyed by (issuer, policy id).
        issuers: Map<(ContractAddress, u256), bool>,
    }

    #[event]
    #[derive(Drop, starknet::Event)]
    pub enum Event {
        #[flat]
        ERC1155Event: ERC1155Component::Event,
        #[flat]
        SRC5Event: SRC5Component::Event,
        PolicyCreated: PolicyCreated,
        PolicyMetadataURLUpdated: PolicyMetadataURLUpdated,
        PolicyRequirementsChanged: PolicyRequirementsChanged,
        PolicyEvaluatorMigrated: PolicyEvaluatorMigrated,
        PolicyCredentialDurationChanged: PolicyCredentialDurationChanged,
        PolicyRetired: PolicyRetired,
        IssuerAdded: IssuerAdded,
        IssuerRemoved: IssuerRemoved,
        CredentialIssued: CredentialIssued,
        CredentialRenewed: CredentialRenewed,
        CredentialRenounced: CredentialRenounced,
        PausedStatusChanged: PausedStatusChanged,
        AdminUpdated: AdminUpdated,
        PolicyEvaluatorUpdated: PolicyEvaluatorUpdated,
        DomainUpdated: DomainUpdated,
        CredentialIssuedBy: CredentialIssuedBy,
        WalletBanned: WalletBanned,
        WalletUnbanned: WalletUnbanned,
    }

    #[derive(Drop, PartialEq, Debug, starknet::Event)]
    pub struct PolicyCreated {
        #[key]
        pub policy_id: u256,
        #[key]
        pub owner: ContractAddress,
    }

    #[derive(Drop, PartialEq, Debug, starknet::Event)]
    pub struct PolicyMetadataURLUpdated {
        #[key]
        pub policy_id: u256,
        pub url: ByteArray,
    }

    #[derive(Drop, PartialEq, Debug, starknet::Event)]
    pub struct PolicyRequirementsChanged {
        #[key]
        pub policy_id: u256,
    }

    #[derive(Drop, PartialEq, Debug, starknet::Event)]
    pub struct PolicyEvaluatorMigrated {
        #[key]
        pub policy_id: u256,
        #[key]
        pub old_evaluator: ContractAddress,
        #[key]
        pub new_evaluator: ContractAddress,
    }

    #[derive(Drop, PartialEq, Debug, starknet::Event)]
    pub struct PolicyCredentialDurationChanged {
        #[key]
        pub policy_id: u256,
        pub credential_duration: u64,
    }

    #[derive(Drop, PartialEq, Debug, starknet::Event)]
    pub struct PolicyRetired {
        #[key]
        pub policy_id: u256,
    }

    #[derive(Drop, PartialEq, Debug, starknet::Event)]
    pub struct IssuerAdded {
        #[key]
        pub policy_id: u256,
        #[key]
        pub issuer: ContractAddress,
    }

    #[derive(Drop, PartialEq, Debug, starknet::Event)]
    pub struct IssuerRemoved {
        #[key]
        pub policy_id: u256,
        #[key]
        pub issuer: ContractAddress,
    }

    #[derive(Drop, PartialEq, Debug, starknet::Event)]
    pub struct CredentialIssued {
        #[key]
        pub wallet: ContractAddress,
        #[key]
        pub policy_id: u256,
        pub held_until: u64,
        pub custom_data: ByteArray,
    }

    #[derive(Drop, PartialEq, Debug, starknet::Event)]
    pub struct CredentialRenewed {
        #[key]
        pub wallet: ContractAddress,
        #[key]
        pub policy_id: u256,
        pub held_until: u64,
        pub custom_data: ByteArray,
    }

    #[derive(Drop, PartialEq, Debug, starknet::Event)]
    pub struct CredentialRenounced {
        #[key]
        pub wallet: ContractAddress,
        #[key]
        pub policy_id: u256,
    }

    #[derive(Drop, PartialEq, Debug, starknet::Event)]
    pub struct PausedStatusChanged {
        pub paused: bool,
    }

    #[derive(Drop, PartialEq, Debug, starknet::Event)]
    pub struct AdminUpdated {
        #[key]
        pub old_admin: ContractAddress,
        #[key]
        pub new_admin: ContractAddress,
    }

    #[derive(Drop, PartialEq, Debug, starknet::Event)]
    pub struct PolicyEvaluatorUpdated {
        #[key]
        pub old_evaluator: ContractAddress,
        #[key]
        pub new_evaluator: ContractAddress,
    }

    #[derive(Drop, PartialEq, Debug, starknet::Event)]
    pub struct DomainUpdated {
        pub old_domain: ByteArray,
        pub new_domain: ByteArray,
    }

    #[derive(Drop, PartialEq, Debug, starknet::Event)]
    pub struct CredentialIssuedBy {
        #[key]
        pub wallet: ContractAddress,
        #[key]
        pub policy_id: u256,
        #[key]
        pub issuer: ContractAddress,
        pub held_until: u64,
    }

    #[derive(Drop, PartialEq, Debug, starknet::Event)]
    pub struct WalletBanned {
        #[key]
        pub wallet: ContractAddress,
        #[key]
        pub policy_id: u256,
    }

    #[derive(Drop, PartialEq, Debug, starknet::Event)]
    pub struct WalletUnbanned {
        #[key]
        pub wallet: ContractAddress,
        #[key]
        pub policy_id: u256,
    }

    #[constructor]
    fn constructor(
        ref self: ContractState,
        domain: ByteArray,
        admin: ContractAddress,
        policy_evaluator: ContractAddress,
    ) {
        assert(admin.is_non_zero() && policy_evaluator.is_non_zero(), Errors::ZERO_ADDRESS);
        // ERC1155("") in Solidity: empty base URI; uri() is overridden per policy below.
        self.erc1155.initializer("");
        self.domain.write(domain);
        self.admin.write(admin);
        self.policy_evaluator.write(policy_evaluator);
    }

    // =========================================================================================
    // Soulbound hook: the Solidity `_update` override
    // =========================================================================================

    impl ERC1155HooksImpl of ERC1155Component::ERC1155HooksTrait<ContractState> {
        fn before_update(
            ref self: ERC1155Component::ComponentState<ContractState>,
            from: ContractAddress,
            to: ContractAddress,
            token_ids: Span<u256>,
            values: Span<u256>,
        ) {
            // Only mints (from 0) and burns (to 0) may move a credential.
            assert(from.is_zero() || to.is_zero(), Errors::TOKEN_IS_SOULBOUND);
        }
    }

    // =========================================================================================
    // Ledger
    // =========================================================================================

    #[abi(embed_v0)]
    impl ZKPassportCredentialsImpl of IZKPassportCredentials<ContractState> {
        /// Create a policy.
        /// - `salt`: creator-scoped namespace: policy id = keccak256(abi.encode(creator, salt)).
        /// - `requirements`: opaque requirements whose schema the current evaluator owns.
        /// - `credential_duration`: seconds a credential stays valid after each issuance or
        ///   renewal; between 1 and `MAX_CREDENTIAL_DURATION` (10 years).
        /// - `metadata_url`: display metadata for the policy's token, served by `uri`.
        /// - `enforce_uniqueness`: one credential per document: each issuance consumes the
        ///   proof's nullifier. Immutable.
        /// - `owner_issuable`: the owner and its issuers may issue without a proof. Immutable.
        /// - `owner_bannable`: the owner and its issuers may ban wallets. Immutable.
        /// - `owner_editable`: the owner may change requirements, evaluator and duration later.
        ///   Immutable.
        fn create_policy(
            ref self: ContractState,
            salt: u256,
            requirements: Span<felt252>,
            credential_duration: u64,
            metadata_url: ByteArray,
            enforce_uniqueness: bool,
            owner_issuable: bool,
            owner_bannable: bool,
            owner_editable: bool,
        ) -> u256 {
            self.assert_not_paused();
            assert(
                is_valid_credential_duration(credential_duration),
                Errors::INVALID_CREDENTIAL_DURATION,
            );
            let evaluator = self.policy_evaluator.read();
            IPolicyEvaluatorDispatcher { contract_address: evaluator }
                .validate_requirements(requirements);

            let owner = get_caller_address();
            let policy_id = derive_policy_id(owner, salt);
            let policy = self.policies.entry(policy_id);
            if policy.owner.read().is_non_zero() {
                Errors::policy_already_exists(policy_id);
            }

            policy.owner.write(owner);
            policy.evaluator.write(evaluator);
            policy
                .config
                .write(
                    PolicyConfig {
                        credential_duration,
                        retired_at: 0,
                        enforce_uniqueness,
                        owner_issuable,
                        owner_bannable,
                        owner_editable,
                    },
                );
            self.write_requirements(policy_id, requirements);
            policy.metadata_url.write(metadata_url.clone());

            self.emit(PolicyCreated { policy_id, owner });
            self.erc1155.emit(ERC1155Component::URI { value: metadata_url, id: policy_id });
            policy_id
        }

        fn get_policy(self: @ContractState, policy_id: u256) -> CredentialsPolicy {
            let policy = self.policies.entry(policy_id);
            let owner = policy.owner.read();
            if owner.is_zero() {
                Errors::policy_not_found(policy_id);
            }
            let config = policy.config.read();
            CredentialsPolicy {
                owner,
                credential_duration: config.credential_duration,
                enforce_uniqueness: config.enforce_uniqueness,
                owner_issuable: config.owner_issuable,
                owner_bannable: config.owner_bannable,
                owner_editable: config.owner_editable,
                evaluator: policy.evaluator.read(),
                requirements: self.read_requirements(policy_id),
                metadata_url: policy.metadata_url.read(),
                retired_at: config.retired_at,
            }
        }

        /// Update the display metadata URL of a policy; policy owner only.
        fn set_metadata_url(ref self: ContractState, policy_id: u256, url: ByteArray) {
            self.assert_policy_owner(policy_id);
            self.policies.entry(policy_id).metadata_url.write(url.clone());
            self.emit(PolicyMetadataURLUpdated { policy_id, url: url.clone() });
            self.erc1155.emit(ERC1155Component::URI { value: url, id: policy_id });
        }

        /// Replace a policy's requirements (`owner_editable` policies only). Validated by the
        /// policy's pinned evaluator; applies to all future issuance and renewals.
        fn set_requirements(ref self: ContractState, policy_id: u256, requirements: Span<felt252>) {
            self.assert_policy_owner(policy_id);
            let policy = self.policies.entry(policy_id);
            assert(policy.config.read().owner_editable, Errors::NOT_EDITABLE);
            IPolicyEvaluatorDispatcher { contract_address: policy.evaluator.read() }
                .validate_requirements(requirements);

            self.write_requirements(policy_id, requirements);
            self.emit(PolicyRequirementsChanged { policy_id });
        }

        /// Move a policy to the current evaluator with requirements in its schema
        /// (`owner_editable` policies only). Credentials and nullifier bindings are untouched.
        /// On `enforce_uniqueness` policies, if the new evaluator proves with a different
        /// nullifier type, a document already bound to one wallet can bind another.
        fn migrate_evaluator(
            ref self: ContractState, policy_id: u256, requirements: Span<felt252>,
        ) {
            self.assert_policy_owner(policy_id);
            let policy = self.policies.entry(policy_id);
            assert(policy.config.read().owner_editable, Errors::NOT_EDITABLE);
            let evaluator = self.policy_evaluator.read();
            IPolicyEvaluatorDispatcher { contract_address: evaluator }
                .validate_requirements(requirements);

            self
                .emit(
                    PolicyEvaluatorMigrated {
                        policy_id, old_evaluator: policy.evaluator.read(), new_evaluator: evaluator,
                    },
                );
            policy.evaluator.write(evaluator);
            self.write_requirements(policy_id, requirements);
            self.emit(PolicyRequirementsChanged { policy_id });
        }

        /// Change how long credentials stay valid from their next issuance or renewal on
        /// (`owner_editable` policies only); issued credentials keep their expiry.
        fn set_credential_duration(
            ref self: ContractState, policy_id: u256, credential_duration: u64,
        ) {
            self.assert_policy_owner(policy_id);
            let policy = self.policies.entry(policy_id);
            let mut config = policy.config.read();
            assert(config.owner_editable, Errors::NOT_EDITABLE);
            assert(
                is_valid_credential_duration(credential_duration),
                Errors::INVALID_CREDENTIAL_DURATION,
            );

            config.credential_duration = credential_duration;
            policy.config.write(config);
            self.emit(PolicyCredentialDurationChanged { policy_id, credential_duration });
        }

        /// Permanently stop new issuance and renewals; existing credentials stay valid until
        /// they expire. Policy owner only.
        fn retire(ref self: ContractState, policy_id: u256) {
            self.assert_policy_owner(policy_id);
            let policy = self.policies.entry(policy_id);
            let mut config = policy.config.read();
            if config.retired_at != 0 {
                Errors::policy_retired(policy_id);
            }
            config.retired_at = get_block_timestamp();
            policy.config.write(config);
            self.emit(PolicyRetired { policy_id });
        }

        fn policy_scope(self: @ContractState, policy_id: u256) -> ByteArray {
            policy_scope(policy_id)
        }

        /// Verify a proof and issue (or renew) a credential for the wallet it is bound to.
        /// Permissionless: anyone holding the proof data may submit it.
        fn issue(ref self: ContractState, policy_id: u256, proof_data: Span<felt252>) {
            self.assert_not_paused();
            let policy = self.policies.entry(policy_id);
            if policy.owner.read().is_zero() {
                Errors::policy_not_found(policy_id);
            }
            let config = policy.config.read();
            if config.retired_at != 0 {
                Errors::policy_retired(policy_id);
            }

            let result = IPolicyEvaluatorDispatcher { contract_address: policy.evaluator.read() }
                .evaluate(
                    self.domain.read(),
                    policy_scope(policy_id),
                    self.read_requirements(policy_id),
                    config.enforce_uniqueness,
                    proof_data,
                );

            let wallet = result.wallet;
            assert(wallet.is_non_zero(), Errors::ZERO_ADDRESS);
            let prior = self.wallet_states.read((wallet, policy_id));
            assert(!prior.banned, Errors::WALLET_BANNED);

            if config.enforce_uniqueness {
                self.consume_nullifier(policy_id, result.nullifier, wallet);
            }

            let held_until = self
                .issue_credential(wallet, policy_id, config.credential_duration, prior);

            if prior.held_until == 0 {
                self
                    .emit(
                        CredentialIssued {
                            wallet, policy_id, held_until, custom_data: result.custom_data,
                        },
                    );
            } else {
                self
                    .emit(
                        CredentialRenewed {
                            wallet, policy_id, held_until, custom_data: result.custom_data,
                        },
                    );
            }
        }

        /// Let `issuer` issue without a proof and ban/unban, as the owner can
        /// (`owner_issuable` policies only). Policy owner only.
        fn add_issuer(ref self: ContractState, issuer: ContractAddress, policy_id: u256) {
            self.assert_policy_owner(policy_id);
            assert(
                self.policies.entry(policy_id).config.read().owner_issuable,
                Errors::NOT_ISSUABLE_BY_OWNER,
            );
            assert(issuer.is_non_zero(), Errors::ZERO_ADDRESS);
            assert(!self.issuers.read((issuer, policy_id)), Errors::ALREADY_ISSUER);

            self.issuers.write((issuer, policy_id), true);
            self.emit(IssuerAdded { policy_id, issuer });
        }

        /// Stop an issuer acting for a policy; its credentials and bans stay. Policy owner only.
        fn remove_issuer(ref self: ContractState, issuer: ContractAddress, policy_id: u256) {
            self.assert_policy_owner(policy_id);
            assert(self.issuers.read((issuer, policy_id)), Errors::NOT_ISSUER);

            self.issuers.write((issuer, policy_id), false);
            self.emit(IssuerRemoved { policy_id, issuer });
        }

        /// Issue (or extend) a credential without a proof (`owner_issuable` policies only).
        /// Never touches nullifier bindings, so it bypasses one-per-document protection.
        fn owner_issue(ref self: ContractState, wallet: ContractAddress, policy_id: u256) {
            self.assert_not_paused();
            self.assert_policy_owner_or_issuer(policy_id);
            let config = self.policies.entry(policy_id).config.read();
            self.owner_issue_one(wallet, policy_id, config, get_caller_address());
        }

        /// `owner_issue` for several wallets, all or nothing.
        fn owner_issue_batch(
            ref self: ContractState, wallets: Span<ContractAddress>, policy_id: u256,
        ) {
            self.assert_not_paused();
            self.assert_policy_owner_or_issuer(policy_id);
            // The policy cannot change during the call, so one read serves every wallet.
            let config = self.policies.entry(policy_id).config.read();
            let issuer = get_caller_address();
            for wallet in wallets {
                self.owner_issue_one(*wallet, policy_id, config, issuer);
            }
        }

        /// Give up the caller's own credential. The nullifier stays bound to the wallet:
        /// releasing it would let a holder renounce and re-issue to a fresh wallet.
        fn renounce(ref self: ContractState, policy_id: u256) {
            let wallet = get_caller_address();
            let prior = self.wallet_states.read((wallet, policy_id));
            assert(prior.held_until != 0, Errors::NOTHING_TO_RENOUNCE);
            self.clear_credential(wallet, policy_id, prior);
            self.emit(CredentialRenounced { wallet, policy_id });
        }

        /// Ban a wallet from a policy, removing any standing credential at once
        /// (`owner_bannable` policies only). Owner or issuer.
        fn ban(ref self: ContractState, wallet: ContractAddress, policy_id: u256) {
            self.assert_policy_owner_or_issuer(policy_id);
            assert(
                self.policies.entry(policy_id).config.read().owner_bannable, Errors::NOT_BANNABLE,
            );
            let prior = self.wallet_states.read((wallet, policy_id));
            assert(!prior.banned, Errors::WALLET_BANNED);
            self.ban_one(wallet, policy_id, prior);
        }

        /// `ban` for several wallets, skipping any already banned.
        fn ban_batch(ref self: ContractState, wallets: Span<ContractAddress>, policy_id: u256) {
            self.assert_policy_owner_or_issuer(policy_id);
            assert(
                self.policies.entry(policy_id).config.read().owner_bannable, Errors::NOT_BANNABLE,
            );
            for wallet in wallets {
                let prior = self.wallet_states.read((*wallet, policy_id));
                if !prior.banned {
                    self.ban_one(*wallet, policy_id, prior);
                }
            }
        }

        /// Lift a ban. Owner or issuer.
        fn unban(ref self: ContractState, wallet: ContractAddress, policy_id: u256) {
            self.assert_policy_owner_or_issuer(policy_id);
            let prior = self.wallet_states.read((wallet, policy_id));
            assert(prior.banned, Errors::NOT_BANNED);
            self.unban_one(wallet, policy_id, prior);
        }

        /// `unban` for several wallets, skipping any not banned.
        fn unban_batch(ref self: ContractState, wallets: Span<ContractAddress>, policy_id: u256) {
            self.assert_policy_owner_or_issuer(policy_id);
            for wallet in wallets {
                let prior = self.wallet_states.read((*wallet, policy_id));
                if prior.banned {
                    self.unban_one(*wallet, policy_id, prior);
                }
            }
        }

        /// Emergency stop for issuance and policy creation; reads, renounce, ban and unban
        /// stay live.
        fn pause(ref self: ContractState) {
            self.assert_only_admin();
            self.paused.write(true);
            self.emit(PausedStatusChanged { paused: true });
        }

        fn unpause(ref self: ContractState) {
            self.assert_only_admin();
            self.paused.write(false);
            self.emit(PausedStatusChanged { paused: false });
        }

        fn transfer_admin(ref self: ContractState, new_admin: ContractAddress) {
            self.assert_only_admin();
            assert(new_admin.is_non_zero(), Errors::ZERO_ADDRESS);
            self.emit(AdminUpdated { old_admin: self.admin.read(), new_admin });
            self.admin.write(new_admin);
        }

        /// Point future policies at a new evaluator; existing policies keep theirs until their
        /// owners call `migrate_evaluator`.
        fn set_policy_evaluator(ref self: ContractState, new_evaluator: ContractAddress) {
            self.assert_only_admin();
            assert(new_evaluator.is_non_zero(), Errors::ZERO_ADDRESS);
            self
                .emit(
                    PolicyEvaluatorUpdated {
                        old_evaluator: self.policy_evaluator.read(), new_evaluator,
                    },
                );
            self.policy_evaluator.write(new_evaluator);
        }

        /// Change the domain proofs must be bound to, for all future issuance.
        fn set_domain(ref self: ContractState, new_domain: ByteArray) {
            self.assert_only_admin();
            self
                .emit(
                    DomainUpdated {
                        old_domain: self.domain.read(), new_domain: new_domain.clone(),
                    },
                );
            self.domain.write(new_domain);
        }

        fn max_credential_duration(self: @ContractState) -> u64 {
            MAX_CREDENTIAL_DURATION
        }

        fn domain(self: @ContractState) -> ByteArray {
            self.domain.read()
        }

        fn admin(self: @ContractState) -> ContractAddress {
            self.admin.read()
        }

        fn policy_evaluator(self: @ContractState) -> ContractAddress {
            self.policy_evaluator.read()
        }

        fn paused(self: @ContractState) -> bool {
            self.paused.read()
        }

        fn held_until(self: @ContractState, wallet: ContractAddress, policy_id: u256) -> u64 {
            self.wallet_states.read((wallet, policy_id)).held_until
        }

        fn nullifier_wallet(
            self: @ContractState, policy_id: u256, nullifier: u256,
        ) -> ContractAddress {
            self.nullifier_wallets.read((policy_id, nullifier))
        }

        fn banned(self: @ContractState, wallet: ContractAddress, policy_id: u256) -> bool {
            self.wallet_states.read((wallet, policy_id)).banned
        }

        fn is_issuer(self: @ContractState, issuer: ContractAddress, policy_id: u256) -> bool {
            self.issuers.read((issuer, policy_id))
        }
    }

    // =========================================================================================
    // ERC-1155 (soulbound)
    // =========================================================================================

    #[abi(embed_v0)]
    impl ERC1155Impl of IERC1155<ContractState> {
        /// 1 while the wallet holds an unexpired credential for the policy, else 0.
        fn balance_of(self: @ContractState, account: ContractAddress, token_id: u256) -> u256 {
            self.time_based_balance(account, token_id, get_block_timestamp())
        }

        /// `balance_of` for each pair (Solidity's `balanceOfBatch` calls the overridden
        /// `balanceOf`, so the batch is time-based too).
        fn balance_of_batch(
            self: @ContractState, accounts: Span<ContractAddress>, token_ids: Span<u256>,
        ) -> Span<u256> {
            assert(
                accounts.len() == token_ids.len(), ERC1155Component::Errors::INVALID_ARRAY_LENGTH,
            );
            let now = get_block_timestamp();
            let mut balances = array![];
            for i in 0..accounts.len() {
                balances.append(self.time_based_balance(*accounts.at(i), *token_ids.at(i), now));
            }
            balances.span()
        }

        /// Runs OpenZeppelin's checks (zero addresses, operator approval), then the soulbound
        /// hook panics with `TokenIsSoulbound`.
        fn safe_transfer_from(
            ref self: ContractState,
            from: ContractAddress,
            to: ContractAddress,
            token_id: u256,
            value: u256,
            data: Span<felt252>,
        ) {
            ERC1155ComponentImpl::safe_transfer_from(ref self, from, to, token_id, value, data)
        }

        fn safe_batch_transfer_from(
            ref self: ContractState,
            from: ContractAddress,
            to: ContractAddress,
            token_ids: Span<u256>,
            values: Span<u256>,
            data: Span<felt252>,
        ) {
            ERC1155ComponentImpl::safe_batch_transfer_from(
                ref self, from, to, token_ids, values, data,
            )
        }

        /// Always false: approvals can never be set.
        fn is_approved_for_all(
            self: @ContractState, owner: ContractAddress, operator: ContractAddress,
        ) -> bool {
            ERC1155ComponentImpl::is_approved_for_all(self, owner, operator)
        }

        /// Always panics: credentials are soulbound.
        fn set_approval_for_all(
            ref self: ContractState, operator: ContractAddress, approved: bool,
        ) {
            panic_with_felt252(Errors::TOKEN_IS_SOULBOUND)
        }
    }

    #[abi(embed_v0)]
    impl ERC1155MetadataURIImpl of IERC1155MetadataURI<ContractState> {
        /// The policy's metadata URL; empty for unknown ids.
        fn uri(self: @ContractState, token_id: u256) -> ByteArray {
            self.policies.entry(token_id).metadata_url.read()
        }
    }

    // =========================================================================================
    // Internal
    // =========================================================================================

    #[generate_trait]
    impl InternalImpl of InternalTrait {
        fn assert_only_admin(self: @ContractState) {
            assert(get_caller_address() == self.admin.read(), Errors::NOT_AUTHORIZED);
        }

        fn assert_not_paused(self: @ContractState) {
            assert(!self.paused.read(), Errors::PAUSED);
        }

        fn assert_policy_owner(self: @ContractState, policy_id: u256) {
            assert(
                self.policies.entry(policy_id).owner.read() == get_caller_address(),
                Errors::NOT_POLICY_OWNER,
            );
        }

        fn assert_policy_owner_or_issuer(self: @ContractState, policy_id: u256) {
            let caller = get_caller_address();
            if self.policies.entry(policy_id).owner.read() != caller
                && !self.issuers.read((caller, policy_id)) {
                panic_with_felt252(Errors::NOT_OWNER_OR_ISSUER);
            }
        }

        fn read_requirements(self: @ContractState, policy_id: u256) -> Span<felt252> {
            let policy = self.policies.entry(policy_id);
            let mut requirements = array![];
            for i in 0..policy.requirements_len.read() {
                requirements.append(policy.requirements.read(i));
            }
            requirements.span()
        }

        /// Overwrites the stored requirements. Slots past the new length keep stale words;
        /// they are never read.
        fn write_requirements(
            ref self: ContractState, policy_id: u256, requirements: Span<felt252>,
        ) {
            let policy = self.policies.entry(policy_id);
            for i in 0..requirements.len() {
                policy.requirements.write(i, *requirements.at(i));
            }
            policy.requirements_len.write(requirements.len());
        }

        fn time_based_balance(
            self: @ContractState, account: ContractAddress, token_id: u256, now: u64,
        ) -> u256 {
            if is_credential_live(self.wallet_states.read((account, token_id)).held_until, now) {
                1
            } else {
                0
            }
        }

        /// `_ownerIssue`; `config` is the policy's, read once by the caller.
        fn owner_issue_one(
            ref self: ContractState,
            wallet: ContractAddress,
            policy_id: u256,
            config: PolicyConfig,
            issuer: ContractAddress,
        ) {
            assert(config.owner_issuable, Errors::NOT_ISSUABLE_BY_OWNER);
            if config.retired_at != 0 {
                Errors::policy_retired(policy_id);
            }
            assert(wallet.is_non_zero(), Errors::ZERO_ADDRESS);
            let prior = self.wallet_states.read((wallet, policy_id));
            assert(!prior.banned, Errors::WALLET_BANNED);

            let held_until = self
                .issue_credential(wallet, policy_id, config.credential_duration, prior);
            self.emit(CredentialIssuedBy { wallet, policy_id, issuer, held_until });
        }

        /// `_issueCredential`: sets the new expiry and mints the token when the wallet holds
        /// none. `prior` is the wallet's record before this call.
        fn issue_credential(
            ref self: ContractState,
            wallet: ContractAddress,
            policy_id: u256,
            credential_duration: u64,
            prior: WalletPolicyState,
        ) -> u64 {
            // The duration bound keeps the sum inside u64, but a truncated expiry would mint a
            // token balance_of masks forever, so never let one land in the past.
            let held_until = match compute_held_until(get_block_timestamp(), credential_duration) {
                Option::Some(held_until) => held_until,
                Option::None => panic_with_felt252(Errors::INVALID_CREDENTIAL_DURATION),
            };
            self
                .wallet_states
                .write((wallet, policy_id), WalletPolicyState { held_until, banned: prior.banned });

            // Raw ERC-1155 balance is 1 exactly when held_until != 0.
            if prior.held_until == 0 {
                // `update` rather than `mint_with_acceptance_check`: the token is issued by
                // proof, not transferred, so the receiver acceptance check would only stop
                // contract wallets without `on_erc1155_received` (or SRC6) from ever holding a
                // credential.
                self
                    .erc1155
                    .update(Zero::zero(), wallet, array![policy_id].span(), array![1].span());
            }
            held_until
        }

        /// The one place nullifier binding is decided. A nullifier is bound to the first wallet
        /// that issues with it under a policy and stays bound for good: renouncing, expiry and
        /// bans do not free it, so a document can only ever re-credential the same wallet.
        fn consume_nullifier(
            ref self: ContractState, policy_id: u256, nullifier: u256, wallet: ContractAddress,
        ) {
            assert(nullifier != 0, Errors::MISSING_NULLIFIER);
            let prior = self.nullifier_wallets.read((policy_id, nullifier));
            if prior.is_zero() {
                self.nullifier_wallets.write((policy_id, nullifier), wallet);
            } else if prior != wallet {
                Errors::sybil_detected(nullifier);
            }
        }

        /// `_clearCredential`: drops the expiry and burns the token if one is held.
        fn clear_credential(
            ref self: ContractState,
            wallet: ContractAddress,
            policy_id: u256,
            prior: WalletPolicyState,
        ) {
            self
                .wallet_states
                .write(
                    (wallet, policy_id), WalletPolicyState { held_until: 0, banned: prior.banned },
                );
            if prior.held_until != 0 {
                self.erc1155.burn(wallet, policy_id, 1);
            }
        }

        /// `_ban`: WalletBanned first, then the burn of any standing credential.
        fn ban_one(
            ref self: ContractState,
            wallet: ContractAddress,
            policy_id: u256,
            prior: WalletPolicyState,
        ) {
            self
                .wallet_states
                .write((wallet, policy_id), WalletPolicyState { held_until: 0, banned: true });
            self.emit(WalletBanned { wallet, policy_id });
            if prior.held_until != 0 {
                self.erc1155.burn(wallet, policy_id, 1);
            }
        }

        fn unban_one(
            ref self: ContractState,
            wallet: ContractAddress,
            policy_id: u256,
            prior: WalletPolicyState,
        ) {
            self
                .wallet_states
                .write(
                    (wallet, policy_id),
                    WalletPolicyState { held_until: prior.held_until, banned: false },
                );
            self.emit(WalletUnbanned { wallet, policy_id });
        }
    }
}
