// SPDX-License-Identifier: Apache-2.0
// Ported from ZKPassport's code (Copyright © 2026 ZKPassport, Apache-2.0) and changed for
// Starknet. See NOTICE.

//! `PolicyEvaluatorV2` for Starknet. The EVM evaluator hands the proof to zkPassport's
//! `RootVerifier` and reads the results through its helper; here the same checks are made in
//! one contract, with a Garaga verifier per `outer_count_N` circuit:
//!
//! 1. The outer proof verifies; Garaga returns its public inputs.
//! 2. Its certificate and circuit registry roots were valid on the proof date.
//! 3. It was made at most one day ago (`PROOF_FRESHNESS`), and not in the future.
//! 4. Its scope and subscope are the ledger's domain and the policy's scope.
//! 5. One of its param commitments is the bind commitment for the wallet, this chain's id and
//!    the custom data, so the wallet and the chain come from the proof.
//! 6. Under a policy that enforces uniqueness, its nullifier type is `unique_identifier_type`.
//!    A salted nullifier must come from zkPassport's OPRF key.
//! 7. Its verification method is allowed, and the age commitment is present when required.
//!
//! The admin (on EVM, zkPassport for their `RootVerifier`) adds verifiers for new circuit versions,
//! points at the root registry and sets the OPRF key hash. Dev mode (mock passports) and the
//! nullifier type are fixed at deployment.

#[starknet::contract]
pub mod PolicyEvaluator {
    use core::num::traits::Zero;
    use starknet::storage::{
        Map, StorageMapReadAccess, StorageMapWriteAccess, StoragePointerReadAccess,
        StoragePointerWriteAccess,
    };
    use starknet::syscalls::call_contract_syscall;
    use starknet::{
        ContractAddress, SyscallResultTrait, get_block_timestamp, get_caller_address, get_tx_info,
    };
    use zkpassport_credentials::evaluator::{IPolicyEvaluator, PolicyEvaluationResult};
    use zkpassport_poseidon2::bind::{bind_commitment, format_starknet_bound_data};
    use zkpassport_registry::interfaces::{IRootRegistryDispatcher, IRootRegistryDispatcherTrait};
    use zkpassport_registry::types::registry_id;
    use crate::public_inputs as pi;
    use crate::public_inputs::nullifier_type;
    use crate::requirements::{age_commitment, decode, is_method_allowed, method, validate};
    use crate::scope::scope_hash;

    /// `PolicyEvaluatorV2.PROOF_FRESHNESS`: one day.
    pub const PROOF_FRESHNESS: u64 = 86400;
    /// `schemaVersion()`: the requirements layout, as on EVM.
    pub const SCHEMA_VERSION: u256 = 2;
    const VERIFY_SELECTOR: felt252 = selector!("verify_ultra_keccak_zk_honk_proof");

    #[storage]
    struct Storage {
        admin: ContractAddress,
        root_registry: ContractAddress,
        /// Garaga verifier for each `outer_count_N`.
        verifiers: Map<u8, ContractAddress>,
        oprf_pk_hash: u256,
        dev_mode: bool,
        unique_identifier_type: u8,
    }

    #[event]
    #[derive(Drop, starknet::Event)]
    pub enum Event {
        VerifierSet: VerifierSet,
        RootRegistrySet: RootRegistrySet,
        OprfKeySet: OprfKeySet,
        AdminTransferred: AdminTransferred,
    }

    #[derive(Drop, starknet::Event)]
    pub struct VerifierSet {
        #[key]
        pub outer_count: u8,
        pub verifier: ContractAddress,
    }

    #[derive(Drop, starknet::Event)]
    pub struct RootRegistrySet {
        pub root_registry: ContractAddress,
    }

    #[derive(Drop, starknet::Event)]
    pub struct OprfKeySet {
        pub oprf_pk_hash: u256,
    }

    #[derive(Drop, starknet::Event)]
    pub struct AdminTransferred {
        pub previous: ContractAddress,
        pub admin: ContractAddress,
    }

    pub mod Errors {
        pub const ONLY_ADMIN: felt252 = 'Caller is not admin';
        pub const ZERO_ADDRESS: felt252 = 'Zero address';
        pub const BAD_TYPE: felt252 = 'Type must be salted or not';
        pub const MALFORMED_PROOF_DATA: felt252 = 'Malformed proof data';
        pub const NO_VERIFIER: felt252 = 'Verifier not found';
        pub const INVALID_PROOF: felt252 = 'Invalid proof';
        pub const BAD_INPUT_COUNT: felt252 = 'Unexpected public input count';
        pub const BAD_DATE: felt252 = 'Invalid proof date';
        pub const STALE_PROOF: felt252 = 'Stale proof';
        pub const BAD_CERT_ROOT: felt252 = 'Invalid certificate root';
        pub const BAD_CIRCUIT_ROOT: felt252 = 'Invalid circuit root';
        pub const WRONG_SCOPE: felt252 = 'Wrong scope';
        pub const NOT_BOUND: felt252 = 'Proof not bound to wallet/chain';
        pub const WRONG_NULLIFIER_TYPE: felt252 = 'Wrong nullifier type';
        pub const BAD_OPRF_KEY: felt252 = 'Invalid OPRF key';
        pub const METHOD_NOT_ALLOWED: felt252 = 'Method not allowed';
        pub const AGE_NOT_MET: felt252 = 'Age requirement not met';
    }

    #[constructor]
    fn constructor(
        ref self: ContractState,
        admin: ContractAddress,
        root_registry: ContractAddress,
        dev_mode: bool,
        unique_identifier_type: u8,
        oprf_pk_hash: u256,
    ) {
        assert(admin.is_non_zero() && root_registry.is_non_zero(), Errors::ZERO_ADDRESS);
        assert(
            unique_identifier_type == nullifier_type::NON_SALTED
                || unique_identifier_type == nullifier_type::SALTED,
            Errors::BAD_TYPE,
        );
        self.admin.write(admin);
        self.root_registry.write(root_registry);
        self.dev_mode.write(dev_mode);
        self.unique_identifier_type.write(unique_identifier_type);
        self.oprf_pk_hash.write(oprf_pk_hash);
    }

    /// What `issue` passes as `proof_data`, Cairo-serialized:
    /// `[outer_count, calldata_len, ...garaga_calldata, wallet, ...custom_data(ByteArray)]`.
    /// The Garaga calldata is handed to the verifier as a slice, without copying it.
    #[derive(Drop)]
    struct ProofData {
        outer_count: u8,
        verifier_calldata: Span<felt252>,
        wallet: ContractAddress,
        custom_data: ByteArray,
    }

    fn parse_proof_data(proof_data: Span<felt252>) -> ProofData {
        assert(proof_data.len() >= 2, Errors::MALFORMED_PROOF_DATA);
        let outer_count: u8 = (*proof_data.at(0)).try_into().expect(Errors::MALFORMED_PROOF_DATA);
        let len: usize = (*proof_data.at(1)).try_into().expect(Errors::MALFORMED_PROOF_DATA);
        assert(proof_data.len() >= len + 3, Errors::MALFORMED_PROOF_DATA);
        let verifier_calldata = proof_data.slice(1, len + 1);
        let mut rest = proof_data.slice(len + 2, proof_data.len() - len - 2);
        let wallet: ContractAddress = Serde::deserialize(ref rest)
            .expect(Errors::MALFORMED_PROOF_DATA);
        let custom_data: ByteArray = Serde::deserialize(ref rest)
            .expect(Errors::MALFORMED_PROOF_DATA);
        assert(rest.len() == 0, Errors::MALFORMED_PROOF_DATA);
        ProofData { outer_count, verifier_calldata, wallet, custom_data }
    }

    #[abi(embed_v0)]
    impl PolicyEvaluatorImpl of IPolicyEvaluator<ContractState> {
        fn validate_requirements(self: @ContractState, requirements: Span<felt252>) {
            validate(requirements);
        }

        fn evaluate(
            self: @ContractState,
            domain: ByteArray,
            subscope: ByteArray,
            requirements: Span<felt252>,
            enforce_uniqueness: bool,
            proof_data: Span<felt252>,
        ) -> PolicyEvaluationResult {
            let data = parse_proof_data(proof_data);

            // 1. The proof. Garaga's verifier returns the public inputs of a valid proof.
            let verifier = self.verifiers.read(data.outer_count);
            assert(verifier.is_non_zero(), Errors::NO_VERIFIER);
            let mut ret = call_contract_syscall(verifier, VERIFY_SELECTOR, data.verifier_calldata)
                .unwrap_syscall();
            let result: Result<Span<u256>, felt252> = Serde::deserialize(ref ret)
                .expect(Errors::INVALID_PROOF);
            let inputs = match result {
                Result::Ok(inputs) => inputs,
                Result::Err(_) => core::panic_with_felt252(Errors::INVALID_PROOF),
            };
            let n = inputs.len();
            assert(n == data.outer_count.into() + 6, Errors::BAD_INPUT_COUNT);

            // 2-3. Date and registry roots.
            let proof_date: u64 = (*inputs.at(pi::CURRENT_DATE))
                .try_into()
                .expect(Errors::BAD_DATE);
            let now = get_block_timestamp();
            assert(proof_date <= now, Errors::BAD_DATE);
            assert(proof_date + PROOF_FRESHNESS >= now, Errors::STALE_PROOF);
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

            // 4. Scope.
            assert(
                *inputs.at(pi::SCOPE) == scope_hash(@domain)
                    && *inputs.at(pi::SUBSCOPE) == scope_hash(@subscope),
                Errors::WRONG_SCOPE,
            );

            // 5. Bound to the wallet, this chain and the custom data.
            let bound = format_starknet_bound_data(
                data.wallet.into(), get_tx_info().chain_id, @data.custom_data,
            );
            let commitments = inputs.slice(pi::PARAM_COMMITMENTS, n - pi::FIXED_INPUTS);
            assert(contains(commitments, bind_commitment(bound.span())), Errors::NOT_BOUND);

            // 6. Nullifier type and OPRF key.
            let proof_type = *inputs.at(n - pi::NULLIFIER_TYPE_FROM_END);
            if enforce_uniqueness {
                let required: u256 = self.unique_identifier_type.read().into();
                // In dev mode the mock type of the same kind is accepted too.
                let mock_ok = self.dev_mode.read() && proof_type == required + 2;
                assert(proof_type == required || mock_ok, Errors::WRONG_NULLIFIER_TYPE);
            } else {
                let mock = proof_type == nullifier_type::NON_SALTED_MOCK.into()
                    || proof_type == nullifier_type::SALTED_MOCK.into();
                assert(!mock || self.dev_mode.read(), Errors::WRONG_NULLIFIER_TYPE);
            }
            if proof_type == nullifier_type::SALTED.into()
                || proof_type == nullifier_type::SALTED_MOCK.into() {
                assert(
                    *inputs.at(n - pi::OPRF_PK_HASH_FROM_END) == self.oprf_pk_hash.read(),
                    Errors::BAD_OPRF_KEY,
                );
            }

            // 7. Requirements.
            let r = decode(requirements);
            let scheme = *inputs.at(n - pi::VERIFICATION_METHOD_FROM_END);
            // Only the passport chip is proven by the circuits this evaluator verifies.
            assert(
                scheme == method::ICAO_CHIP
                    && is_method_allowed(scheme, r.allowed_verification_methods.span()),
                Errors::METHOD_NOT_ALLOWED,
            );
            if r.min_age > 0 {
                assert(contains(commitments, age_commitment(r.min_age)), Errors::AGE_NOT_MET);
            }

            PolicyEvaluationResult {
                wallet: data.wallet,
                nullifier: *inputs.at(n - pi::SCOPED_NULLIFIER_FROM_END),
                custom_data: data.custom_data,
            }
        }

        fn schema_version(self: @ContractState) -> u256 {
            SCHEMA_VERSION
        }
    }

    fn contains(values: Span<u256>, value: u256) -> bool {
        for v in values {
            if *v == value {
                return true;
            }
        }
        false
    }

    #[starknet::interface]
    pub trait IPolicyEvaluatorAdmin<TState> {
        fn set_verifier(ref self: TState, outer_count: u8, verifier: ContractAddress);
        fn set_root_registry(ref self: TState, root_registry: ContractAddress);
        fn set_oprf_pk_hash(ref self: TState, oprf_pk_hash: u256);
        fn transfer_admin(ref self: TState, admin: ContractAddress);
        fn verifier(self: @TState, outer_count: u8) -> ContractAddress;
        fn root_registry(self: @TState) -> ContractAddress;
        fn oprf_pk_hash(self: @TState) -> u256;
        fn dev_mode(self: @TState) -> bool;
        fn unique_identifier_type(self: @TState) -> u8;
        fn admin(self: @TState) -> ContractAddress;
    }

    #[abi(embed_v0)]
    impl AdminImpl of IPolicyEvaluatorAdmin<ContractState> {
        fn set_verifier(ref self: ContractState, outer_count: u8, verifier: ContractAddress) {
            self.only_admin();
            self.verifiers.write(outer_count, verifier);
            self.emit(VerifierSet { outer_count, verifier });
        }

        fn set_root_registry(ref self: ContractState, root_registry: ContractAddress) {
            self.only_admin();
            assert(root_registry.is_non_zero(), Errors::ZERO_ADDRESS);
            self.root_registry.write(root_registry);
            self.emit(RootRegistrySet { root_registry });
        }

        fn set_oprf_pk_hash(ref self: ContractState, oprf_pk_hash: u256) {
            self.only_admin();
            self.oprf_pk_hash.write(oprf_pk_hash);
            self.emit(OprfKeySet { oprf_pk_hash });
        }

        fn transfer_admin(ref self: ContractState, admin: ContractAddress) {
            self.only_admin();
            assert(admin.is_non_zero(), Errors::ZERO_ADDRESS);
            let previous = self.admin.read();
            self.admin.write(admin);
            self.emit(AdminTransferred { previous, admin });
        }

        fn verifier(self: @ContractState, outer_count: u8) -> ContractAddress {
            self.verifiers.read(outer_count)
        }

        fn root_registry(self: @ContractState) -> ContractAddress {
            self.root_registry.read()
        }

        fn oprf_pk_hash(self: @ContractState) -> u256 {
            self.oprf_pk_hash.read()
        }

        fn dev_mode(self: @ContractState) -> bool {
            self.dev_mode.read()
        }

        fn unique_identifier_type(self: @ContractState) -> u8 {
            self.unique_identifier_type.read()
        }

        fn admin(self: @ContractState) -> ContractAddress {
            self.admin.read()
        }
    }

    #[generate_trait]
    impl InternalImpl of InternalTrait {
        fn only_admin(self: @ContractState) {
            assert(get_caller_address() == self.admin.read(), Errors::ONLY_ADMIN);
        }
    }
}
