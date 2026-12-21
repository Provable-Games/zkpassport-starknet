// SPDX-License-Identifier: Apache-2.0
// Ported from ZKPassport's code (Copyright © 2026 ZKPassport, Apache-2.0) and changed for
// Starknet. See NOTICE.

//! Shared fixtures for the ported registry tests.
//!
//! Constants mirror registry-contracts/test/TestConstants.sol and the `keccak256("...")` values
//! the Solidity tests use (computed off-chain, so roots and ids are byte-for-byte the same).
//! The contracts never read the block timestamp, so `vm.warp(t)` becomes a local `now = t` and
//! the value is passed explicitly, exactly as the Solidity tests pass `block.timestamp`.

use snforge_std::{ContractClassTrait, DeclareResultTrait, declare};
use starknet::ContractAddress;
use zkpassport_registry::interfaces::{
    IRegistryInstanceDispatcher, IRegistryInstanceSafeDispatcher, IRootRegistryDispatcher,
    IRootRegistrySafeDispatcher,
};
use zkpassport_registry::types::RootValidationMode;

// TestConstants.sol
pub const DEFAULT_TREE_HEIGHT: u32 = 12;
pub const DEFAULT_VALIDITY_WINDOW: u64 = 3600; // 1 hour
pub fn default_validation_mode() -> RootValidationMode {
    RootValidationMode::LatestOnly
}

/// Foundry's default `block.timestamp`.
pub const START_TIMESTAMP: u64 = 1;

// keccak256("...") values used by the Solidity tests
pub const TEST_ROOT_1: u256 = 0x9aaedec17684574af20ef61bd6e7cab4000454130d05836b8b7f4776743d4dc6;
pub const TEST_ROOT_2: u256 = 0x811bbaddd2e8aa4cd36b441eeea87aa387112c443cc1b86a2f4efc1481f52ecf;
pub const TEST_ROOT_3: u256 = 0xe138b1df0d855ec49b23b7ba728a4c7263c0c9e7e24800fba3c255b5df6634d5;
pub const TEST_IPFS_CID_1: u256 =
    0x6bb8bdbee2ff372910f10102a5dcca7c7572b98b5636773b03e5af527df36321;
pub const TEST_IPFS_CID_2: u256 =
    0x0a9514d8c058eedb685698ab2d547e6a16622e35e4aa22f4baf117435587f37d;
pub const TEST_IPFS_CID_3: u256 =
    0x1a34d551c737b6ae6fa354eaf7a71231932f16afb3398ff10faa2a2afb6988b4;
pub const TEST_METADATA_1: u256 =
    0xf8170405ca385fbf27bf00802d281882091f3f984ee9d0439414b414d04a5ed0;
pub const TEST_METADATA_2: u256 =
    0xcce41642ec1404e5c6724e5aaddf0bf0c98060c95884a04537062f53451e817f;
pub const TEST_METADATA_3: u256 =
    0xbe060be166fdf8903ca3be6cf79c9206b1d57813047fac098c79a0a5ed509356;
pub const TEST_ROOT: u256 = 0x629dd0d7a4b86374a0c8fba23ea7a76b2b411ff4c6b264a095ae046f0b91435f;
pub const CERTIFICATE_REGISTRY_ID: u256 =
    0x76db9af3a91a864c5796d95b113ea4def162a74aa77c9dd4b2bb1d1c82479bfe;
pub const CIRCUIT_REGISTRY_ID: u256 =
    0xcecfe4e71162c6cd4ebb2e22c0b7d08779f2f76c1c7d21f9bfefb0457dee8acf;
pub const NON_EXISTENT_REGISTRY_ID: u256 =
    0x1bbe6c70790be5cdd93a3554ff76a4db773228eb990f151de97ede20425fb74a;
pub const ANOTHER_REGISTRY_ID: u256 =
    0x5bfbbf75311ec002834031d73fa30bfe8bdf675f4a3df72443841490c4b49d02;
pub const TEST_CONFIG_KEY: u256 =
    0xfc6555591dd4110e9022f614889611db25460b9bceae1e83a0be214407a2bc3d;
pub const TEST_CONFIG_VALUE: u256 =
    0x2613e64654000eab01e59b51c4de472d4ec49a8c1ded03f4d44d91b7391d3b81;
pub const TEST_CONFIG_VALUE_1: u256 =
    0x131148739e7611ca78c2e0f3c3efcf4fbde231d6784d068c491dc730be692d66;
pub const TEST_CONFIG_VALUE_2: u256 =
    0x35ef21376bf2a340a80503b85594b9211bf2215bd2a686300349fb147665c42d;
pub const TEST_CONFIG_KEY_1: u256 =
    0x3972158db6441dc84982ead7ff6e895e7ad852271d7592d2d7ec84b8dd446a80;
pub const TEST_CONFIG_KEY_2: u256 =
    0xe138d9e365f2974f64ecbf135599cd27abd93855458b4627f25cf5d49e8affa3;

pub fn addr(value: felt252) -> ContractAddress {
    value.try_into().unwrap()
}

pub fn zero_address() -> ContractAddress {
    addr(0)
}

// ---------------------------------------------------------------------------------------------
// RegistryInstance
// ---------------------------------------------------------------------------------------------

#[derive(Drop, Copy)]
pub struct Instance {
    pub address: ContractAddress,
    pub registry: IRegistryInstanceDispatcher,
    pub safe: IRegistryInstanceSafeDispatcher,
}

pub fn instance_at(address: ContractAddress) -> Instance {
    Instance {
        address,
        registry: IRegistryInstanceDispatcher { contract_address: address },
        safe: IRegistryInstanceSafeDispatcher { contract_address: address },
    }
}

pub fn instance_calldata(
    admin: ContractAddress,
    oracle: ContractAddress,
    guardian: ContractAddress,
    tree_height: u32,
    mode: RootValidationMode,
    validity_window_secs: u64,
) -> Array<felt252> {
    let mut calldata = array![];
    admin.serialize(ref calldata);
    oracle.serialize(ref calldata);
    guardian.serialize(ref calldata);
    tree_height.serialize(ref calldata);
    mode.serialize(ref calldata);
    validity_window_secs.serialize(ref calldata);
    calldata
}

/// Deploys a `RegistryInstance`; `Err` carries the constructor's panic data.
pub fn try_deploy_instance(
    admin: ContractAddress,
    oracle: ContractAddress,
    guardian: ContractAddress,
    tree_height: u32,
    mode: RootValidationMode,
    validity_window_secs: u64,
) -> Result<ContractAddress, Array<felt252>> {
    let class = declare("RegistryInstance").unwrap().contract_class();
    let calldata = instance_calldata(
        admin, oracle, guardian, tree_height, mode, validity_window_secs,
    );
    match class.deploy(@calldata) {
        Result::Ok((address, _)) => Result::Ok(address),
        Result::Err(panic_data) => Result::Err(panic_data),
    }
}

pub fn deploy_instance(
    admin: ContractAddress,
    oracle: ContractAddress,
    guardian: ContractAddress,
    tree_height: u32,
    mode: RootValidationMode,
    validity_window_secs: u64,
) -> Instance {
    instance_at(
        try_deploy_instance(admin, oracle, guardian, tree_height, mode, validity_window_secs)
            .unwrap(),
    )
}

// ---------------------------------------------------------------------------------------------
// RootRegistry
// ---------------------------------------------------------------------------------------------

#[derive(Drop, Copy)]
pub struct Root {
    pub address: ContractAddress,
    pub registry: IRootRegistryDispatcher,
    pub safe: IRootRegistrySafeDispatcher,
}

pub fn deploy_root_registry(admin: ContractAddress, guardian: ContractAddress) -> Root {
    let class = declare("RootRegistry").unwrap().contract_class();
    let mut calldata = array![];
    admin.serialize(ref calldata);
    guardian.serialize(ref calldata);
    let (address, _) = class.deploy(@calldata).unwrap();
    Root {
        address,
        registry: IRootRegistryDispatcher { contract_address: address },
        safe: IRootRegistrySafeDispatcher { contract_address: address },
    }
}

// ---------------------------------------------------------------------------------------------
// vm.expectRevert("msg")
// ---------------------------------------------------------------------------------------------

/// Asserts that a safe-dispatcher call (or a deploy) reverted with `expected` as its first
/// panic word.
pub fn assert_reverted_with<T, +Drop<T>>(result: Result<T, Array<felt252>>, expected: felt252) {
    match result {
        Result::Ok(_) => panic!("expected the call to revert, but it succeeded"),
        Result::Err(panic_data) => {
            assert!(panic_data.len() > 0, "reverted without panic data");
            assert_eq!(*panic_data.at(0), expected);
        },
    }
}
