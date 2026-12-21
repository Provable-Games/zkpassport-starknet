// SPDX-License-Identifier: Apache-2.0

//! Records Starknet accounts as unique humans from zkPassport proofs.
//!
//! The player's phone makes zkPassport's subproofs ("fast" mode); our prover wraps them in an
//! `outer_count_N` ZK proof, which a Garaga verifier checks here. The checks follow zkPassport's
//! EVM `SubVerifier.verify`, narrowed to what this service accepts:
//! - certificate and circuit registry roots valid at the proof's date (our `RootRegistry` copy)
//! - proof date within the validity period
//! - domain and scope match this service
//! - param commitments equal the configured policy, with the `bind` commitment computed here for
//!   the caller, so a proof bound to one account cannot register another
//! - only passports/ID cards read from the chip (`ICAO_CHIP`); device-attested and Aadhaar
//!   credentials need extra attestation checks the EVM verifier makes and this one does not
//! - exactly one nullifier type (salted or not), so one document yields one identifier; mock
//!   nullifiers only when deployed with `dev_mode`
//! - each scoped nullifier registers one account, and each account one nullifier

#[starknet::contract]
pub mod PersonhoodValidator {
    use core::num::traits::Zero;
    use core::panic_with_felt252;
    use starknet::storage::{
        Map, MutableVecTrait, StorageMapReadAccess, StorageMapWriteAccess, StoragePointerReadAccess,
        StoragePointerWriteAccess, Vec, VecTrait,
    };
    use starknet::syscalls::call_contract_syscall;
    use starknet::{ContractAddress, SyscallResultTrait, get_block_timestamp, get_caller_address};
    use zkpassport_poseidon2::bind::{bind_commitment, format_bound_data};
    use zkpassport_registry::interfaces::{IRootRegistryDispatcher, IRootRegistryDispatcherTrait};
    use zkpassport_registry::types::registry_id;
    use crate::interfaces::{IPersonhoodValidator, Policy};
    use crate::public_inputs as pi;
    use crate::public_inputs::{nullifier_type, verification_method};
    use crate::scope::scope_hash;

    const VERIFY_SELECTOR: felt252 = selector!("verify_ultra_keccak_zk_honk_proof");

    pub mod Errors {
        pub const NOT_ADMIN: felt252 = 'Not authorized: admin only';
        pub const PAUSED: felt252 = 'Contract is paused';
        pub const ZERO_ADDRESS: felt252 = 'Address cannot be zero';
        pub const NO_VERIFIER: felt252 = 'Verifier not found';
        pub const NO_POLICY: felt252 = 'Policy not set';
        pub const BAD_POLICY: felt252 = 'Policy needs one bind slot';
        pub const BAD_OUTER_COUNT: felt252 = 'Outer count too small';
        pub const INVALID_PROOF: felt252 = 'Invalid proof';
        pub const BAD_INPUT_COUNT: felt252 = 'Unexpected public input count';
        pub const BAD_CERT_ROOT: felt252 = 'Invalid certificate root';
        pub const BAD_CIRCUIT_ROOT: felt252 = 'Invalid circuit root';
        pub const BAD_DATE: felt252 = 'Proof outside validity period';
        pub const BAD_SCOPE: felt252 = 'Invalid domain or scope';
        pub const BAD_COMMITMENT: felt252 = 'Invalid param commitment';
        pub const BAD_METHOD: felt252 = 'Verification method not allowed';
        pub const BAD_NULLIFIER_TYPE: felt252 = 'Nullifier type not allowed';
        pub const BAD_OPRF_KEY: felt252 = 'Invalid OPRF public key';
        pub const ZERO_NULLIFIER: felt252 = 'Nullifier is zero';
        pub const NULLIFIER_USED: felt252 = 'Already registered';
        pub const ACCOUNT_REGISTERED: felt252 = 'Account already registered';
        pub const NOT_REGISTERED: felt252 = 'Account not registered';
        pub const BAD_TYPE_SETTING: felt252 = 'Type must be salted or not';
        pub const OPRF_KEY_NEEDED: felt252 = 'Salted needs OPRF key hash';
        pub const ZERO_PERIOD: felt252 = 'Validity period is zero';
        pub const ALREADY_EXPIRED: felt252 = 'Proof older than registration';
    }

    #[storage]
    struct Storage {
        admin: ContractAddress,
        paused: bool,
        dev_mode: bool,
        root_registry: ContractAddress,
        verifiers: Map<u8, ContractAddress>,
        policy_outer_count: u8,
        policy_commitments: Vec<u256>,
        scope_hash: u256,
        subscope_hash: u256,
        bind_custom_data: ByteArray,
        validity_period_secs: u64,
        nullifier_type: u8,
        oprf_pk_hash: u256,
        account_of: Map<u256, ContractAddress>,
        nullifier_of: Map<ContractAddress, u256>,
        registered_at: Map<ContractAddress, u64>,
        expires_at: Map<ContractAddress, u64>,
        registered_count: u64,
        registration_ttl_secs: u64,
    }

    #[event]
    #[derive(Drop, starknet::Event)]
    pub enum Event {
        Registered: Registered,
        Revoked: Revoked,
        RegistrationTtlUpdated: RegistrationTtlUpdated,
        PolicyUpdated: PolicyUpdated,
        VerifierUpdated: VerifierUpdated,
        RootRegistryUpdated: RootRegistryUpdated,
        ServiceUpdated: ServiceUpdated,
        BindCustomDataUpdated: BindCustomDataUpdated,
        ValidityPeriodUpdated: ValidityPeriodUpdated,
        NullifierTypeUpdated: NullifierTypeUpdated,
        PausedStatusChanged: PausedStatusChanged,
        AdminUpdated: AdminUpdated,
    }

    #[derive(Drop, starknet::Event)]
    pub struct Registered {
        #[key]
        pub account: ContractAddress,
        #[key]
        pub nullifier: u256,
        pub proof_date: u64,
        pub expires_at: u64,
        pub verification_method: u256,
    }

    #[derive(Drop, starknet::Event)]
    pub struct RegistrationTtlUpdated {
        pub secs: u64,
    }

    #[derive(Drop, starknet::Event)]
    pub struct Revoked {
        #[key]
        pub account: ContractAddress,
        #[key]
        pub nullifier: u256,
    }

    #[derive(Drop, starknet::Event)]
    pub struct PolicyUpdated {
        pub outer_count: u8,
        pub commitments: Span<u256>,
    }

    #[derive(Drop, starknet::Event)]
    pub struct VerifierUpdated {
        #[key]
        pub outer_count: u8,
        pub verifier: ContractAddress,
    }

    #[derive(Drop, starknet::Event)]
    pub struct RootRegistryUpdated {
        pub root_registry: ContractAddress,
    }

    #[derive(Drop, starknet::Event)]
    pub struct ServiceUpdated {
        pub domain: ByteArray,
        pub scope: ByteArray,
        pub scope_hash: u256,
        pub subscope_hash: u256,
    }

    #[derive(Drop, starknet::Event)]
    pub struct BindCustomDataUpdated {
        pub custom_data: ByteArray,
    }

    #[derive(Drop, starknet::Event)]
    pub struct ValidityPeriodUpdated {
        pub secs: u64,
    }

    #[derive(Drop, starknet::Event)]
    pub struct NullifierTypeUpdated {
        pub nullifier_type: u8,
        pub oprf_pk_hash: u256,
    }

    #[derive(Drop, starknet::Event)]
    pub struct PausedStatusChanged {
        pub paused: bool,
    }

    #[derive(Drop, starknet::Event)]
    pub struct AdminUpdated {
        pub old_admin: ContractAddress,
        pub new_admin: ContractAddress,
    }

    /// `dev_mode` is fixed at deployment: it lets mock (test passport) nullifiers register, so it
    /// must stay false on mainnet.
    #[constructor]
    fn constructor(
        ref self: ContractState,
        admin: ContractAddress,
        root_registry: ContractAddress,
        domain: ByteArray,
        scope: ByteArray,
        bind_custom_data: ByteArray,
        validity_period_secs: u64,
        registration_ttl_secs: u64,
        dev_mode: bool,
    ) {
        assert(admin.is_non_zero(), Errors::ZERO_ADDRESS);
        assert(root_registry.is_non_zero(), Errors::ZERO_ADDRESS);
        assert(validity_period_secs > 0, Errors::ZERO_PERIOD);
        self.admin.write(admin);
        self.root_registry.write(root_registry);
        self.dev_mode.write(dev_mode);
        self._set_service(domain, scope);
        self.bind_custom_data.write(bind_custom_data);
        self.validity_period_secs.write(validity_period_secs);
        assert(registration_ttl_secs > 0, Errors::ZERO_PERIOD);
        self.registration_ttl_secs.write(registration_ttl_secs);
        self.nullifier_type.write(nullifier_type::NON_SALTED);
    }

    #[abi(embed_v0)]
    impl PersonhoodValidatorImpl of IPersonhoodValidator<ContractState> {
        fn register(ref self: ContractState, proof: Span<felt252>) -> u256 {
            assert(!self.paused.read(), Errors::PAUSED);
            let caller = get_caller_address();
            // An account registers again only once its registration has expired.
            assert(!self._is_active(caller), Errors::ACCOUNT_REGISTERED);

            let outer_count = self.policy_outer_count.read();
            assert(outer_count != 0, Errors::NO_POLICY);
            let verifier = self.verifiers.read(outer_count);
            assert(verifier.is_non_zero(), Errors::NO_VERIFIER);

            // Garaga's verifier returns the public inputs of a valid proof (and panics or
            // returns Err otherwise), so everything below reads proven values.
            // `proof` is the verifier's calldata as-is (Garaga's proof array with its length
            // prefix), passed through without copying it.
            let mut ret = call_contract_syscall(verifier, VERIFY_SELECTOR, proof).unwrap_syscall();
            let result: Result<Span<u256>, felt252> = Serde::deserialize(ref ret)
                .expect(Errors::INVALID_PROOF);
            let inputs = match result {
                Result::Ok(inputs) => inputs,
                Result::Err(_) => panic_with_felt252(Errors::INVALID_PROOF),
            };
            let n = inputs.len();
            assert(n == outer_count.into() + 6, Errors::BAD_INPUT_COUNT);

            // Registry roots, valid at the date the proof was made.
            let proof_date: u64 = match (*inputs.at(pi::CURRENT_DATE)).try_into() {
                Option::Some(d) => d,
                Option::None => panic_with_felt252(Errors::BAD_DATE),
            };
            let roots = IRootRegistryDispatcher { contract_address: self.root_registry.read() };
            assert(
                roots
                    .is_root_valid(
                        registry_id::CERTIFICATE,
                        *inputs.at(pi::CERTIFICATE_REGISTRY_ROOT),
                        proof_date,
                    ),
                Errors::BAD_CERT_ROOT,
            );
            assert(
                roots
                    .is_root_valid(
                        registry_id::CIRCUIT, *inputs.at(pi::CIRCUIT_REGISTRY_ROOT), proof_date,
                    ),
                Errors::BAD_CIRCUIT_ROOT,
            );

            // DateUtils.isDateValid: now >= date and date + period > now.
            let now = get_block_timestamp();
            let period = self.validity_period_secs.read();
            assert(now >= proof_date && proof_date + period > now, Errors::BAD_DATE);

            assert(
                *inputs.at(pi::SCOPE) == self.scope_hash.read()
                    && *inputs.at(pi::SUBSCOPE) == self.subscope_hash.read(),
                Errors::BAD_SCOPE,
            );

            // Param commitments: the policy, with the caller's bind commitment in its 0 slot.
            let bind = self._bind_commitment(caller);
            let count = self.policy_commitments.len();
            let mut i: u64 = 0;
            while i != count {
                let mut expected = self.policy_commitments.at(i).read();
                if expected == 0 {
                    expected = bind;
                }
                let index: usize = pi::PARAM_COMMITMENTS + i.try_into().unwrap();
                assert(*inputs.at(index) == expected, Errors::BAD_COMMITMENT);
                i += 1;
            }

            let method = *inputs.at(n - pi::VERIFICATION_METHOD_FROM_END);
            assert(method == verification_method::ICAO_CHIP, Errors::BAD_METHOD);

            let proof_type = *inputs.at(n - pi::NULLIFIER_TYPE_FROM_END);
            let required = self.nullifier_type.read();
            let mut allowed: u256 = required.into();
            if self.dev_mode.read() {
                // The mock type of the same kind (NON_SALTED -> NON_SALTED_MOCK, SALTED ->
                // SALTED_MOCK) is also accepted, never the other kind.
                if proof_type == (required + 2).into() {
                    allowed = proof_type;
                }
            }
            assert(proof_type == allowed, Errors::BAD_NULLIFIER_TYPE);
            if required == nullifier_type::SALTED {
                assert(
                    *inputs.at(n - pi::OPRF_PK_HASH_FROM_END) == self.oprf_pk_hash.read(),
                    Errors::BAD_OPRF_KEY,
                );
            }

            let nullifier = *inputs.at(n - pi::SCOPED_NULLIFIER_FROM_END);
            assert(nullifier.is_non_zero(), Errors::ZERO_NULLIFIER);

            // A passport holds one live registration. Once it expires, the passport may register
            // again from the same account or move to a new one; the old link is cleared.
            let holder = self.account_of.read(nullifier);
            if holder.is_zero() {
                self.registered_count.write(self.registered_count.read() + 1);
            } else if holder != caller {
                assert(!self._is_active(holder), Errors::NULLIFIER_USED);
                self._clear_account(holder);
            }
            // The caller's previous (expired) registration from another passport is released.
            let previous = self.nullifier_of.read(caller);
            if previous.is_non_zero() && previous != nullifier {
                self.account_of.write(previous, Zero::zero());
                self.registered_count.write(self.registered_count.read() - 1);
            }

            // Counted from when the phone made the proof, not from when it is submitted.
            let expires_at = proof_date + self.registration_ttl_secs.read();
            assert(expires_at > now, Errors::ALREADY_EXPIRED);
            self.account_of.write(nullifier, caller);
            self.nullifier_of.write(caller, nullifier);
            self.registered_at.write(caller, now);
            self.expires_at.write(caller, expires_at);
            self
                .emit(
                    Registered {
                        account: caller,
                        nullifier,
                        proof_date,
                        expires_at,
                        verification_method: method,
                    },
                );
            nullifier
        }

        /// True while the account holds an unexpired registration.
        fn is_registered(self: @ContractState, account: ContractAddress) -> bool {
            self._is_active(account)
        }

        fn expires_at(self: @ContractState, account: ContractAddress) -> u64 {
            self.expires_at.read(account)
        }

        fn registration_ttl_secs(self: @ContractState) -> u64 {
            self.registration_ttl_secs.read()
        }

        fn set_registration_ttl(ref self: ContractState, secs: u64) {
            self._only_admin();
            assert(secs > 0, Errors::ZERO_PERIOD);
            self.registration_ttl_secs.write(secs);
            self.emit(RegistrationTtlUpdated { secs });
        }

        fn nullifier_of(self: @ContractState, account: ContractAddress) -> u256 {
            self.nullifier_of.read(account)
        }

        fn account_of(self: @ContractState, nullifier: u256) -> ContractAddress {
            self.account_of.read(nullifier)
        }

        fn registered_at(self: @ContractState, account: ContractAddress) -> u64 {
            self.registered_at.read(account)
        }

        fn registered_count(self: @ContractState) -> u64 {
            self.registered_count.read()
        }

        fn expected_bind_commitment(self: @ContractState, account: ContractAddress) -> u256 {
            self._bind_commitment(account)
        }

        fn policy(self: @ContractState) -> Policy {
            let mut commitments: Array<u256> = array![];
            let count = self.policy_commitments.len();
            let mut i: u64 = 0;
            while i != count {
                commitments.append(self.policy_commitments.at(i).read());
                i += 1;
            }
            Policy { outer_count: self.policy_outer_count.read(), commitments: commitments.span() }
        }

        fn verifier(self: @ContractState, outer_count: u8) -> ContractAddress {
            self.verifiers.read(outer_count)
        }

        fn root_registry(self: @ContractState) -> ContractAddress {
            self.root_registry.read()
        }

        fn scope_hash(self: @ContractState) -> u256 {
            self.scope_hash.read()
        }

        fn subscope_hash(self: @ContractState) -> u256 {
            self.subscope_hash.read()
        }

        fn bind_custom_data(self: @ContractState) -> ByteArray {
            self.bind_custom_data.read()
        }

        fn validity_period_secs(self: @ContractState) -> u64 {
            self.validity_period_secs.read()
        }

        fn nullifier_type(self: @ContractState) -> u8 {
            self.nullifier_type.read()
        }

        fn oprf_pk_hash(self: @ContractState) -> u256 {
            self.oprf_pk_hash.read()
        }

        fn dev_mode(self: @ContractState) -> bool {
            self.dev_mode.read()
        }

        fn admin(self: @ContractState) -> ContractAddress {
            self.admin.read()
        }

        fn paused(self: @ContractState) -> bool {
            self.paused.read()
        }

        fn set_policy(ref self: ContractState, policy: Policy) {
            self._only_admin();
            assert(policy.outer_count >= 4, Errors::BAD_OUTER_COUNT);
            assert(
                policy.commitments.len() == policy.outer_count.into() - 3, Errors::BAD_INPUT_COUNT,
            );
            let mut bind_slots = 0;
            for c in policy.commitments {
                if *c == 0 {
                    bind_slots += 1;
                }
            }
            assert(bind_slots == 1, Errors::BAD_POLICY);

            // Overwrite in place, then shrink if the new list is shorter.
            let old_len = self.policy_commitments.len();
            let mut i: u64 = 0;
            for c in policy.commitments {
                if i < old_len {
                    self.policy_commitments.at(i).write(*c);
                } else {
                    self.policy_commitments.push(*c);
                }
                i += 1;
            }
            while self.policy_commitments.len() > i {
                let _ = self.policy_commitments.pop();
            }
            self.policy_outer_count.write(policy.outer_count);
            self
                .emit(
                    PolicyUpdated {
                        outer_count: policy.outer_count, commitments: policy.commitments,
                    },
                );
        }

        fn set_verifier(ref self: ContractState, outer_count: u8, verifier: ContractAddress) {
            self._only_admin();
            self.verifiers.write(outer_count, verifier);
            self.emit(VerifierUpdated { outer_count, verifier });
        }

        fn set_root_registry(ref self: ContractState, root_registry: ContractAddress) {
            self._only_admin();
            assert(root_registry.is_non_zero(), Errors::ZERO_ADDRESS);
            self.root_registry.write(root_registry);
            self.emit(RootRegistryUpdated { root_registry });
        }

        fn set_service(ref self: ContractState, domain: ByteArray, scope: ByteArray) {
            self._only_admin();
            self._set_service(domain, scope);
        }

        fn set_bind_custom_data(ref self: ContractState, custom_data: ByteArray) {
            self._only_admin();
            self.bind_custom_data.write(custom_data.clone());
            self.emit(BindCustomDataUpdated { custom_data });
        }

        fn set_validity_period(ref self: ContractState, secs: u64) {
            self._only_admin();
            assert(secs > 0, Errors::ZERO_PERIOD);
            self.validity_period_secs.write(secs);
            self.emit(ValidityPeriodUpdated { secs });
        }

        /// Switching type changes every player's identifier: only do it before launch.
        fn set_nullifier_type(ref self: ContractState, nullifier_type: u8, oprf_pk_hash: u256) {
            self._only_admin();
            assert(
                nullifier_type == nullifier_type::NON_SALTED
                    || nullifier_type == nullifier_type::SALTED,
                Errors::BAD_TYPE_SETTING,
            );
            if nullifier_type == nullifier_type::SALTED {
                assert(oprf_pk_hash.is_non_zero(), Errors::OPRF_KEY_NEEDED);
            }
            self.nullifier_type.write(nullifier_type);
            self.oprf_pk_hash.write(oprf_pk_hash);
            self.emit(NullifierTypeUpdated { nullifier_type, oprf_pk_hash });
        }

        /// Frees an account and its nullifier, e.g. when a player loses a wallet and proves again
        /// from a new one.
        fn revoke(ref self: ContractState, account: ContractAddress) {
            self._only_admin();
            let nullifier = self.nullifier_of.read(account);
            assert(nullifier.is_non_zero(), Errors::NOT_REGISTERED);
            self.account_of.write(nullifier, Zero::zero());
            self._clear_account(account);
            self.registered_count.write(self.registered_count.read() - 1);
            self.emit(Revoked { account, nullifier });
        }

        fn set_paused(ref self: ContractState, paused: bool) {
            self._only_admin();
            self.paused.write(paused);
            self.emit(PausedStatusChanged { paused });
        }

        fn transfer_admin(ref self: ContractState, new_admin: ContractAddress) {
            self._only_admin();
            assert(new_admin.is_non_zero(), Errors::ZERO_ADDRESS);
            let old_admin = self.admin.read();
            self.admin.write(new_admin);
            self.emit(AdminUpdated { old_admin, new_admin });
        }
    }

    #[generate_trait]
    impl InternalImpl of InternalTrait {
        fn _is_active(self: @ContractState, account: ContractAddress) -> bool {
            self.nullifier_of.read(account).is_non_zero()
                && get_block_timestamp() < self.expires_at.read(account)
        }

        fn _clear_account(ref self: ContractState, account: ContractAddress) {
            self.nullifier_of.write(account, 0);
            self.registered_at.write(account, 0);
            self.expires_at.write(account, 0);
        }

        fn _only_admin(self: @ContractState) {
            assert(get_caller_address() == self.admin.read(), Errors::NOT_ADMIN);
        }

        fn _set_service(ref self: ContractState, domain: ByteArray, scope: ByteArray) {
            let domain_hash = scope_hash(@domain);
            let scope_value_hash = scope_hash(@scope);
            self.scope_hash.write(domain_hash);
            self.subscope_hash.write(scope_value_hash);
            self
                .emit(
                    ServiceUpdated {
                        domain, scope, scope_hash: domain_hash, subscope_hash: scope_value_hash,
                    },
                );
        }

        fn _bind_commitment(self: @ContractState, account: ContractAddress) -> u256 {
            let custom = self.bind_custom_data.read();
            let mut bytes: Array<u8> = array![];
            let mut i = 0;
            while i != custom.len() {
                bytes.append(custom.at(i).unwrap());
                i += 1;
            }
            let data = format_bound_data(account.into(), bytes.span());
            bind_commitment(data.span())
        }
    }
}
