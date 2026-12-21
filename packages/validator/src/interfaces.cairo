// SPDX-License-Identifier: Apache-2.0

use starknet::ContractAddress;

/// The verifier Garaga generates for an UltraKeccakZKHonk verification key. It returns the
/// proof's public inputs when the proof is valid.
#[starknet::interface]
pub trait IUltraKeccakZKHonkVerifier<TState> {
    fn verify_ultra_keccak_zk_honk_proof(
        self: @TState, full_proof_with_hints: Span<felt252>,
    ) -> Result<Span<u256>, felt252>;
}

/// What the validator accepts. `commitments` lists the param commitments the outer proof must
/// carry, in order; the single 0 entry marks where the bind commitment for the caller goes.
#[derive(Drop, Serde, Clone, PartialEq, Debug)]
pub struct Policy {
    /// N of outer_count_N; selects the Garaga verifier.
    pub outer_count: u8,
    pub commitments: Span<u256>,
}

#[starknet::interface]
pub trait IPersonhoodValidator<TState> {
    /// Verifies a zkPassport outer proof and records the caller as a unique human.
    /// `proof` is the verifier's calldata exactly: Garaga's proof array with its length first
    /// (`[len, ...garaga_calldata]`). It is passed to the verifier without being copied, which
    /// saves ~4.6M L2 gas over re-serializing it.
    fn register(ref self: TState, proof: Span<felt252>) -> u256;

    // Reads
    fn is_registered(self: @TState, account: ContractAddress) -> bool;
    fn nullifier_of(self: @TState, account: ContractAddress) -> u256;
    fn account_of(self: @TState, nullifier: u256) -> ContractAddress;
    fn registered_at(self: @TState, account: ContractAddress) -> u64;
    /// When the account's registration ends: proof date + registration TTL. 0 if none.
    fn expires_at(self: @TState, account: ContractAddress) -> u64;
    /// Passports currently linked to an account, expired links included until reused.
    fn registered_count(self: @TState) -> u64;
    fn registration_ttl_secs(self: @TState) -> u64;
    /// The bind commitment a proof must carry for `account`.
    fn expected_bind_commitment(self: @TState, account: ContractAddress) -> u256;
    fn policy(self: @TState) -> Policy;
    fn verifier(self: @TState, outer_count: u8) -> ContractAddress;
    fn root_registry(self: @TState) -> ContractAddress;
    fn scope_hash(self: @TState) -> u256;
    fn subscope_hash(self: @TState) -> u256;
    fn bind_custom_data(self: @TState) -> ByteArray;
    fn validity_period_secs(self: @TState) -> u64;
    fn nullifier_type(self: @TState) -> u8;
    fn oprf_pk_hash(self: @TState) -> u256;
    fn dev_mode(self: @TState) -> bool;
    fn admin(self: @TState) -> ContractAddress;
    fn paused(self: @TState) -> bool;

    // Admin
    fn set_policy(ref self: TState, policy: Policy);
    fn set_verifier(ref self: TState, outer_count: u8, verifier: ContractAddress);
    fn set_root_registry(ref self: TState, root_registry: ContractAddress);
    fn set_service(ref self: TState, domain: ByteArray, scope: ByteArray);
    fn set_bind_custom_data(ref self: TState, custom_data: ByteArray);
    fn set_validity_period(ref self: TState, secs: u64);
    /// Applies to registrations made after the change.
    fn set_registration_ttl(ref self: TState, secs: u64);
    fn set_nullifier_type(ref self: TState, nullifier_type: u8, oprf_pk_hash: u256);
    fn revoke(ref self: TState, account: ContractAddress);
    fn set_paused(ref self: TState, paused: bool);
    fn transfer_admin(ref self: TState, new_admin: ContractAddress);
}
