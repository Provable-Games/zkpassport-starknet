// SPDX-License-Identifier: Apache-2.0
// Ported from ZKPassport's code (Copyright © 2026 ZKPassport, Apache-2.0) and changed for
// Starknet. See NOTICE.

//! Shared fixtures: the Cairo form of ZKPassportCredentialsTestBase.sol.
//!
//! - `makeAddr("x")` is the short-string address `'x'`.
//! - `vm.warp(t)` is `warp(t)` (a global block-timestamp cheat, so the test reads it too).
//! - `vm.prank(x)` is `prank(s, x)`: the next call into the ledger comes from `x`.
//! - `vm.expectRevert(E)` is `assert_reverted_with(s.safe.f(..), E)` on a safe dispatcher; for
//!   errors carrying an argument, `assert_reverted_with_data` checks the argument too.
//! - The base deploys `PolicyEvaluatorV2` on a `MockRootVerifier`; here that is
//!   `MockPolicyEvaluator` on `MockRootVerifier` (see those modules for what they keep).
//! - `_params()` (abi-encoded proof verification params) becomes `params()`: opaque words the
//!   mocks ignore.

use openzeppelin_interfaces::erc1155::{
    IERC1155Dispatcher, IERC1155MetadataURIDispatcher, IERC1155SafeDispatcher,
};
use snforge_std::{
    CheatSpan, ContractClassTrait, DeclareResultTrait, cheat_caller_address, declare, load,
    map_entry_address, start_cheat_block_timestamp_global,
};
use starknet::{ContractAddress, get_block_timestamp};
use zkpassport_credentials::interfaces::{
    IZKPassportCredentialsDispatcher, IZKPassportCredentialsDispatcherTrait,
    IZKPassportCredentialsSafeDispatcher,
};
use crate::mock_policy_evaluator::{
    MockRequirements, SANCTIONS_NONE, deploy_mock_policy_evaluator, encode_requirements,
};
use crate::mock_root_verifier::{
    IMockRootVerifierDispatcher, IMockRootVerifierDispatcherTrait, deploy_mock_root_verifier,
};

pub const DAY: u64 = 86400;
/// `vm.warp(1_700_000_000)` in every Solidity `setUp`.
pub const START: u64 = 1_700_000_000;

pub fn domain() -> ByteArray {
    "zkpassport.id"
}

pub fn addr(value: felt252) -> ContractAddress {
    value.try_into().unwrap()
}

pub fn zero() -> ContractAddress {
    addr(0)
}

pub fn admin() -> ContractAddress {
    addr('admin')
}

pub fn creator() -> ContractAddress {
    addr('creator')
}

pub fn wallet() -> ContractAddress {
    addr('wallet')
}

pub fn warp(timestamp: u64) {
    start_cheat_block_timestamp_global(timestamp);
}

pub fn now() -> u64 {
    get_block_timestamp()
}

#[derive(Drop, Copy)]
pub struct Setup {
    pub address: ContractAddress,
    pub ledger: IZKPassportCredentialsDispatcher,
    pub safe: IZKPassportCredentialsSafeDispatcher,
    pub token: IERC1155Dispatcher,
    pub token_safe: IERC1155SafeDispatcher,
    pub metadata: IERC1155MetadataURIDispatcher,
    /// The `MockPolicyEvaluator` deployed with the ledger (`evaluator` in the Solidity base).
    pub evaluator: ContractAddress,
    /// Its root verifier (`mockVerifier` / `mockHelper`).
    pub verifier: IMockRootVerifierDispatcher,
}

pub fn credentials_calldata(
    domain: ByteArray, admin: ContractAddress, evaluator: ContractAddress,
) -> Array<felt252> {
    let mut calldata = array![];
    domain.serialize(ref calldata);
    admin.serialize(ref calldata);
    evaluator.serialize(ref calldata);
    calldata
}

/// Deploys the ledger; `Err` carries the constructor's panic data.
pub fn try_deploy_credentials(
    domain: ByteArray, admin: ContractAddress, evaluator: ContractAddress,
) -> Result<ContractAddress, Array<felt252>> {
    let class = declare("ZKPassportCredentials").unwrap().contract_class();
    match class.deploy(@credentials_calldata(domain, admin, evaluator)) {
        Result::Ok((address, _)) => Result::Ok(address),
        Result::Err(panic_data) => Result::Err(panic_data),
    }
}

pub fn at(
    address: ContractAddress, evaluator: ContractAddress, verifier: ContractAddress,
) -> Setup {
    Setup {
        address,
        ledger: IZKPassportCredentialsDispatcher { contract_address: address },
        safe: IZKPassportCredentialsSafeDispatcher { contract_address: address },
        token: IERC1155Dispatcher { contract_address: address },
        token_safe: IERC1155SafeDispatcher { contract_address: address },
        metadata: IERC1155MetadataURIDispatcher { contract_address: address },
        evaluator,
        verifier: IMockRootVerifierDispatcher { contract_address: verifier },
    }
}

/// `_deployZKPassportCredentials(verifier)`.
pub fn deploy_credentials(verifier: ContractAddress) -> Setup {
    let evaluator = deploy_mock_policy_evaluator(verifier);
    let address = try_deploy_credentials(domain(), admin(), evaluator).unwrap();
    at(address, evaluator, verifier)
}

/// `vm.warp(1_700_000_000); _deployWithMocks();`: a ledger on a live mock verifier whose proofs
/// are bound to `wallet()` with empty custom data.
pub fn deploy_with_mocks() -> Setup {
    warp(START);
    let verifier = deploy_mock_root_verifier();
    verifier.set_bound_data(wallet(), "");
    deploy_credentials(verifier.contract_address)
}

/// `_requirements(minAge, sanctionsMode, excludedNationalities)` for `MockPolicyEvaluator`.
pub fn requirements(
    min_age: u8, sanctions_mode: u8, excluded_nationalities: Array<felt252>,
) -> Span<felt252> {
    encode_requirements(@MockRequirements { min_age, sanctions_mode, excluded_nationalities })
}

/// `_requirements(0, SanctionsMode.NONE, noCountries)`.
pub fn default_requirements() -> Span<felt252> {
    requirements(0, SANCTIONS_NONE, array![])
}

/// `_params()`.
pub fn params() -> Span<felt252> {
    array!['proof', 'public inputs'].span()
}

/// `vm.prank(caller)`: the next call into the ledger comes from `caller`.
pub fn prank(s: Setup, caller: ContractAddress) {
    cheat_caller_address(s.address, caller, CheatSpan::TargetCalls(1));
}

/// `createPolicy` as `caller`.
pub fn create_policy_as(
    s: Setup,
    caller: ContractAddress,
    salt: u256,
    requirements: Span<felt252>,
    credential_duration: u64,
    metadata_url: ByteArray,
    enforce_uniqueness: bool,
    owner_issuable: bool,
    owner_bannable: bool,
    owner_editable: bool,
) -> u256 {
    prank(s, caller);
    s
        .ledger
        .create_policy(
            salt,
            requirements,
            credential_duration,
            metadata_url,
            enforce_uniqueness,
            owner_issuable,
            owner_bannable,
            owner_editable,
        )
}

/// `_createDefaultPolicy()`: salt 1, 30 days, proof-only.
pub fn create_default_policy(s: Setup) -> u256 {
    create_policy_as(
        s,
        creator(),
        1,
        default_requirements(),
        30 * DAY,
        "https://policy.example/1",
        false,
        false,
        false,
        false,
    )
}

/// `zkPassportCredentials.issue(policyId, _params())`.
pub fn issue(s: Setup, policy_id: u256) {
    s.ledger.issue(policy_id, params());
}

pub fn balance(s: Setup, account: ContractAddress, policy_id: u256) -> u256 {
    openzeppelin_interfaces::erc1155::IERC1155DispatcherTrait::balance_of(
        s.token, account, policy_id,
    )
}

/// The raw ERC-1155 balance in the OpenZeppelin component's storage (Solidity's
/// `super.balanceOf`), read straight from storage.
pub fn raw_balance(s: Setup, account: ContractAddress, policy_id: u256) -> u256 {
    let mut keys = array![];
    (policy_id, account).serialize(ref keys);
    let slot = map_entry_address(selector!("ERC1155_balances"), keys.span());
    let words = load(s.address, slot, 2);
    u256 { low: (*words.at(0)).try_into().unwrap(), high: (*words.at(1)).try_into().unwrap() }
}

// ---------------------------------------------------------------------------------------------
// vm.expectRevert
// ---------------------------------------------------------------------------------------------

/// Asserts that a safe-dispatcher call (or a deploy) reverted with `expected` as its first
/// panic word. Nested failures (an evaluator panicking under the ledger) keep the callee's
/// error first.
pub fn assert_reverted_with<T, +Drop<T>>(result: Result<T, Array<felt252>>, expected: felt252) {
    match result {
        Result::Ok(_) => panic!("expected the call to revert, but it succeeded"),
        Result::Err(panic_data) => {
            assert!(panic_data.len() > 0, "reverted without panic data");
            assert_eq!(*panic_data.at(0), expected);
        },
    }
}

/// `vm.expectRevert(abi.encodeWithSelector(E, arg))`: the panic data starts with `expected`
/// (the error word and its Serde-encoded argument).
pub fn assert_reverted_with_data<T, +Drop<T>>(
    result: Result<T, Array<felt252>>, expected: Array<felt252>,
) {
    match result {
        Result::Ok(_) => panic!("expected the call to revert, but it succeeded"),
        Result::Err(panic_data) => {
            assert!(panic_data.len() >= expected.len(), "panic data too short");
            for i in 0..expected.len() {
                assert_eq!(*panic_data.at(i), *expected.at(i));
            }
        },
    }
}

/// `vm.expectRevert()` with no data: any revert.
pub fn assert_reverted<T, +Drop<T>>(result: Result<T, Array<felt252>>) {
    assert!(result.is_err(), "expected the call to revert, but it succeeded");
}

/// Panic data of a ledger error carrying a u256 argument.
pub fn error_with(error: felt252, value: u256) -> Array<felt252> {
    zkpassport_credentials::credentials::ZKPassportCredentials::Errors::with_u256(error, value)
}
