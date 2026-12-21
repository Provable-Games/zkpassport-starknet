// SPDX-License-Identifier: Apache-2.0
// Ported from ZKPassport's code (Copyright © 2026 ZKPassport, Apache-2.0) and changed for
// Starknet. See NOTICE.

//! snforge port of ZKPassport's Foundry suite for the EVM registry
//! (registry-contracts/test/RegistryInstance.t.sol and RootRegistry.t.sol).
//!
//! - `test_registry_instance` ports RegistryInstance.t.sol (54 tests), then adds the
//!   `batch_update_roots` tests their suite does not have and the two intentional differences.
//! - `test_root_registry` ports RootRegistry.t.sol (33 tests), then adds a few checks against a
//!   real `RegistryInstance` (their suite only uses `MockRegistry`).
//! - `mock_registry` ports test/MockRegistry.sol.

pub mod helpers;
pub mod mock_registry;
#[feature("safe_dispatcher")]
mod test_registry_instance;
#[feature("safe_dispatcher")]
mod test_root_registry;
