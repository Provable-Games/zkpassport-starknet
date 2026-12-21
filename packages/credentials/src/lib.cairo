// SPDX-License-Identifier: Apache-2.0
// Ported from ZKPassport's code (Copyright © 2026 ZKPassport, Apache-2.0) and changed for
// Starknet. See NOTICE.

//! Cairo port of ZKPassport's on-chain credentials ledger (`ZKPassportCredentials`) and the
//! `IPolicyEvaluator` interface it delegates proof judgment to.

pub mod credentials;
pub mod evaluator;
pub mod interfaces;
pub mod logic;
pub mod types;
