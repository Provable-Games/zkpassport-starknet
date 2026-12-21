// SPDX-License-Identifier: Apache-2.0
// Ported from ZKPassport's code (Copyright © 2026 ZKPassport, Apache-2.0) and changed for
// Starknet. See NOTICE.

use starknet::ContractAddress;
use crate::types::CredentialsPolicy;

/// The ledger surface of `ZKPassportCredentials`, function for function with the Solidity
/// contract (snake_case names). The ERC-1155 surface (`balance_of`, `balance_of_batch`,
/// `safe_transfer_from`, `safe_batch_transfer_from`, `set_approval_for_all`,
/// `is_approved_for_all`, `uri`) is OpenZeppelin's `IERC1155` / `IERC1155MetadataURI`, and
/// `supports_interface` is `ISRC5`.
#[starknet::interface]
pub trait IZKPassportCredentials<TState> {
    // ---------------------------------------------------------------------------------------
    // Policies
    // ---------------------------------------------------------------------------------------

    /// Create a policy; its id is `keccak256(abi.encode(caller, salt))` and is also the
    /// ERC-1155 token id of its credentials.
    fn create_policy(
        ref self: TState,
        salt: u256,
        requirements: Span<felt252>,
        credential_duration: u64,
        metadata_url: ByteArray,
        enforce_uniqueness: bool,
        owner_issuable: bool,
        owner_bannable: bool,
        owner_editable: bool,
    ) -> u256;
    /// Get a policy. Panics for unknown ids.
    fn get_policy(self: @TState, policy_id: u256) -> CredentialsPolicy;
    fn set_metadata_url(ref self: TState, policy_id: u256, url: ByteArray);
    fn set_requirements(ref self: TState, policy_id: u256, requirements: Span<felt252>);
    fn migrate_evaluator(ref self: TState, policy_id: u256, requirements: Span<felt252>);
    fn set_credential_duration(ref self: TState, policy_id: u256, credential_duration: u64);
    fn retire(ref self: TState, policy_id: u256);
    /// The proof subscope for a policy: `"0x"` + the policy id as 64 lowercase hex digits.
    fn policy_scope(self: @TState, policy_id: u256) -> ByteArray;

    // ---------------------------------------------------------------------------------------
    // Issuance
    // ---------------------------------------------------------------------------------------

    fn issue(ref self: TState, policy_id: u256, proof_data: Span<felt252>);
    fn add_issuer(ref self: TState, issuer: ContractAddress, policy_id: u256);
    fn remove_issuer(ref self: TState, issuer: ContractAddress, policy_id: u256);
    fn owner_issue(ref self: TState, wallet: ContractAddress, policy_id: u256);
    fn owner_issue_batch(ref self: TState, wallets: Span<ContractAddress>, policy_id: u256);
    fn renounce(ref self: TState, policy_id: u256);

    // ---------------------------------------------------------------------------------------
    // Bans
    // ---------------------------------------------------------------------------------------

    fn ban(ref self: TState, wallet: ContractAddress, policy_id: u256);
    fn ban_batch(ref self: TState, wallets: Span<ContractAddress>, policy_id: u256);
    fn unban(ref self: TState, wallet: ContractAddress, policy_id: u256);
    fn unban_batch(ref self: TState, wallets: Span<ContractAddress>, policy_id: u256);

    // ---------------------------------------------------------------------------------------
    // Admin
    // ---------------------------------------------------------------------------------------

    fn pause(ref self: TState);
    fn unpause(ref self: TState);
    fn transfer_admin(ref self: TState, new_admin: ContractAddress);
    fn set_policy_evaluator(ref self: TState, new_evaluator: ContractAddress);
    fn set_domain(ref self: TState, new_domain: ByteArray);

    // ---------------------------------------------------------------------------------------
    // Public state (the Solidity auto-generated getters)
    // ---------------------------------------------------------------------------------------

    /// `MAX_CREDENTIAL_DURATION()`.
    fn max_credential_duration(self: @TState) -> u64;
    fn domain(self: @TState) -> ByteArray;
    fn admin(self: @TState) -> ContractAddress;
    fn policy_evaluator(self: @TState) -> ContractAddress;
    fn paused(self: @TState) -> bool;
    fn held_until(self: @TState, wallet: ContractAddress, policy_id: u256) -> u64;
    fn nullifier_wallet(self: @TState, policy_id: u256, nullifier: u256) -> ContractAddress;
    fn banned(self: @TState, wallet: ContractAddress, policy_id: u256) -> bool;
    fn is_issuer(self: @TState, issuer: ContractAddress, policy_id: u256) -> bool;
}
