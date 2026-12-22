// SPDX-License-Identifier: Apache-2.0
// Ported from ZKPassport's code (Copyright © 2026 ZKPassport, Apache-2.0) and changed for
// Starknet. See NOTICE.

//! Cairo port of ZKPassport's `IPolicyEvaluator` (onchain-credentials/contracts/src/
//! IPolicyEvaluator.sol).
//!
//! A policy evaluator owns a requirements schema and judges proofs against it: it verifies the
//! proof, applies proof checks (scope, freshness, binding), evaluates the policy requirements and
//! returns the result the ledger issues from. Policies pin the evaluator in force at their
//! creation, so deploying a new evaluator never affects existing policies unless their owners
//! migrate them.
//!
//! Solidity `bytes` are `Span<felt252>` here (Cairo-serialized, opaque to the ledger), `string`
//! is `ByteArray`, `bytes32` is `u256` and `address` is `ContractAddress`.
//!
//! The Solidity interface marks `validateRequirements`, `evaluate` and `schemaVersion` as `view`,
//! so the EVM ledger calls them with STATICCALL. Starknet has no static call: the `@TState`
//! receiver only stops the evaluator writing its own storage through this ABI entry point. See
//! the ledger's module doc for what that means for the ledger.

use starknet::ContractAddress;

/// What an evaluator returns for a proof that passed: the wallet to credit, the proof's
/// nullifier, and proof-bound custom data.
#[derive(Drop, Serde, Clone, PartialEq, Debug)]
pub struct PolicyEvaluationResult {
    pub wallet: ContractAddress,
    pub nullifier: u256,
    pub custom_data: ByteArray,
}

#[starknet::interface]
pub trait IPolicyEvaluator<TState> {
    /// Panics unless `requirements` decodes to a well-formed value for this evaluator's schema.
    fn validate_requirements(self: @TState, requirements: Span<felt252>);
    /// Verify a proof end to end and judge it against a policy's requirements; panics on failure.
    fn evaluate(
        self: @TState,
        domain: ByteArray,
        subscope: ByteArray,
        requirements: Span<felt252>,
        enforce_uniqueness: bool,
        proof_data: Span<felt252>,
    ) -> PolicyEvaluationResult;
    fn schema_version(self: @TState) -> u256;
}
