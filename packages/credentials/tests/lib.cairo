// SPDX-License-Identifier: Apache-2.0
// Ported from ZKPassport's code (Copyright © 2026 ZKPassport, Apache-2.0) and changed for
// Starknet. See NOTICE.

//! snforge port of ZKPassport's Foundry suite for the credentials ledger
//! (onchain-credentials/contracts/test/ZKPassportCredentials.*.t.sol), through mock evaluators.
//!
//! Each `test_<name>` file ports `ZKPassportCredentials.<name>.t.sol`, keeping every Solidity
//! test name in snake_case and the Solidity order. Tests that only exercise zkPassport's
//! PolicyEvaluatorV1/V2 and the EVM MockVerifier are not ported; each file's doc comment lists
//! the ones it skips. Not ported at all: devMode.t.sol (4 tests) and
//! verificationMethods.t.sol (7 tests), which test only the evaluator.
//!
//! - `mock_root_verifier`: MockVerifier.sol (MockRootVerifier + MockVerifierHelper).
//! - `mock_policy_evaluator`: stand-in for PolicyEvaluatorV2, the evaluator the Solidity base
//!   deploys.
//! - `mock_evaluator_v1_2`, `mock_result_evaluator`: MockEvaluatorV1_2.sol and
//!   MockResultEvaluator.sol.
//! - `test_logic`, `test_extras`: added tests (pure functions, ERC-1155 surface, constructor).
//! - `gas_probe`: gas benchmarks for `issue`.

mod gas_probe;
pub mod helpers;
pub mod mock_evaluator_v1_2;
pub mod mock_policy_evaluator;
pub mod mock_result_evaluator;
pub mod mock_root_verifier;
#[feature("safe_dispatcher")]
mod test_admin;
#[feature("safe_dispatcher")]
mod test_ban;
#[feature("safe_dispatcher")]
mod test_credential;
#[feature("safe_dispatcher")]
mod test_evaluator;
#[feature("safe_dispatcher")]
mod test_extras;
#[feature("safe_dispatcher")]
mod test_fuzz;
#[feature("safe_dispatcher")]
mod test_issue;
mod test_logic;
mod test_nullifier_type;
#[feature("safe_dispatcher")]
mod test_owner_issue;
#[feature("safe_dispatcher")]
mod test_policies;
#[feature("safe_dispatcher")]
mod test_predicates;
#[feature("safe_dispatcher")]
mod test_retire;
