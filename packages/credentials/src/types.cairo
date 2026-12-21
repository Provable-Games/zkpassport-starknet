// SPDX-License-Identifier: Apache-2.0
// Ported from ZKPassport's code (Copyright © 2026 ZKPassport, Apache-2.0) and changed for
// Starknet. See NOTICE.

//! Public types of the credentials ledger and the packed storage records behind them.
//!
//! The Solidity contract keeps each policy field and each per-wallet mapping in its own slot.
//! Here the fields read together on every issuance share one storage slot, which saves storage
//! reads on `issue` without changing any observable behaviour:
//!
//! - `PolicyConfig`: credential duration, retirement time and the four policy flags.
//! - `WalletPolicyState`: a wallet's `held_until` and `banned` for one policy.

use starknet::ContractAddress;
use starknet::storage_access::StorePacking;

/// `CredentialsPolicy` of the Solidity contract, as returned by `get_policy`.
#[derive(Drop, Serde, Clone, PartialEq, Debug)]
pub struct CredentialsPolicy {
    pub owner: ContractAddress,
    pub credential_duration: u64,
    pub enforce_uniqueness: bool,
    pub owner_issuable: bool,
    pub owner_bannable: bool,
    pub owner_editable: bool,
    pub evaluator: ContractAddress,
    pub requirements: Span<felt252>,
    pub metadata_url: ByteArray,
    pub retired_at: u64,
}

/// The fixed-size part of a policy, packed into one felt252.
#[derive(Drop, Copy, PartialEq, Debug)]
pub struct PolicyConfig {
    pub credential_duration: u64,
    pub retired_at: u64,
    pub enforce_uniqueness: bool,
    pub owner_issuable: bool,
    pub owner_bannable: bool,
    pub owner_editable: bool,
}

/// A wallet's credential record for one policy, packed into one u128.
#[derive(Drop, Copy, PartialEq, Debug, Default)]
pub struct WalletPolicyState {
    /// Expiry of the wallet's credential; 0 when it holds none.
    pub held_until: u64,
    pub banned: bool,
}

const TWO_POW_64: u128 = 0x10000000000000000;

const FLAG_ENFORCE_UNIQUENESS: u128 = 1;
const FLAG_OWNER_ISSUABLE: u128 = 2;
const FLAG_OWNER_BANNABLE: u128 = 4;
const FLAG_OWNER_EDITABLE: u128 = 8;

fn flag(set: bool, bit: u128) -> u128 {
    if set {
        bit
    } else {
        0
    }
}

fn has(flags: u128, bit: u128) -> bool {
    flags & bit != 0
}

/// Layout: bits 0..64 credential duration, 64..128 retired_at, 128..132 the four flags.
pub impl PolicyConfigStorePacking of StorePacking<PolicyConfig, felt252> {
    fn pack(value: PolicyConfig) -> felt252 {
        let low: u128 = value.credential_duration.into() + value.retired_at.into() * TWO_POW_64;
        let high: u128 = flag(value.enforce_uniqueness, FLAG_ENFORCE_UNIQUENESS)
            + flag(value.owner_issuable, FLAG_OWNER_ISSUABLE)
            + flag(value.owner_bannable, FLAG_OWNER_BANNABLE)
            + flag(value.owner_editable, FLAG_OWNER_EDITABLE);
        // high < 16, so the value is below 2^132 and always fits a felt252.
        u256 { low, high }.try_into().unwrap()
    }

    fn unpack(value: felt252) -> PolicyConfig {
        let packed: u256 = value.into();
        let (retired_at, credential_duration) = DivRem::div_rem(
            packed.low, TWO_POW_64.try_into().unwrap(),
        );
        PolicyConfig {
            credential_duration: credential_duration.try_into().unwrap(),
            retired_at: retired_at.try_into().unwrap(),
            enforce_uniqueness: has(packed.high, FLAG_ENFORCE_UNIQUENESS),
            owner_issuable: has(packed.high, FLAG_OWNER_ISSUABLE),
            owner_bannable: has(packed.high, FLAG_OWNER_BANNABLE),
            owner_editable: has(packed.high, FLAG_OWNER_EDITABLE),
        }
    }
}

/// Layout: bits 0..64 held_until, bit 64 banned.
pub impl WalletPolicyStateStorePacking of StorePacking<WalletPolicyState, u128> {
    fn pack(value: WalletPolicyState) -> u128 {
        value.held_until.into() + flag(value.banned, TWO_POW_64)
    }

    fn unpack(value: u128) -> WalletPolicyState {
        let (banned, held_until) = DivRem::div_rem(value, TWO_POW_64.try_into().unwrap());
        WalletPolicyState { held_until: held_until.try_into().unwrap(), banned: banned != 0 }
    }
}
