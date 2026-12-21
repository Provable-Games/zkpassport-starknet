// SPDX-License-Identifier: Apache-2.0

//! Fixtures: two outer_count_5 ZK proofs made from the same test passport (zkPassport's test
//! helper, fast-mode subproofs, our outer proof), each bound to a different Starknet account
//! with custom data "starknet:SN_SEPOLIA", domain "provable.games", scope "personhood".
//! Policy: [disclose_bytes commitment, bind commitment].

use snforge_std::fs::{FileTrait, read_txt};
use snforge_std::{
    ContractClassTrait, DeclareResultTrait, declare, start_cheat_block_timestamp_global,
    start_cheat_caller_address, stop_cheat_caller_address,
};
use starknet::ContractAddress;
use zkpassport_registry::interfaces::{
    IRegistryInstanceDispatcher, IRegistryInstanceDispatcherTrait, IRootRegistryDispatcher,
    IRootRegistryDispatcherTrait,
};
use zkpassport_registry::types::{RootValidationMode, registry_id};
use zkpassport_validator::interfaces::{
    IPersonhoodValidatorDispatcher, IPersonhoodValidatorDispatcherTrait,
    IPersonhoodValidatorSafeDispatcher, Policy,
};

pub const ACCOUNT_0: felt252 = 0x04a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f;
pub const ACCOUNT_1: felt252 = 0x0222222222222222222222222222222222222222222222222222222222222222;
pub const DOMAIN: felt252 = 'provable.games';
pub const SCOPE: felt252 = 'personhood';
pub const CUSTOM_DATA: felt252 = 'starknet:SN_SEPOLIA';
pub const VALIDITY: u64 = 7 * 86400;
/// One year: 365 days.
pub const REGISTRATION_TTL: u64 = 365 * 86400;
pub const CERT_WINDOW: u64 = 86400;
pub const CIRCUIT_WINDOW: u64 = 2592000;

pub fn addr(value: felt252) -> ContractAddress {
    value.try_into().unwrap()
}

pub fn admin() -> ContractAddress {
    addr('admin')
}

pub fn oracle() -> ContractAddress {
    addr('oracle')
}

pub fn ba(short: felt252) -> ByteArray {
    let mut out: ByteArray = "";
    if short != 0 {
        let len: u256 = short.into();
        let mut n = 0;
        let mut x = len;
        while x != 0 {
            x = x / 256;
            n += 1;
        }
        out.append_word(short, n);
    }
    out
}

pub fn calldata(account: u8) -> Span<felt252> {
    let file = if account == 0 {
        FileTrait::new("tests/fixtures/acct0_calldata.txt")
    } else {
        FileTrait::new("tests/fixtures/acct1_calldata.txt")
    };
    read_txt(@file).span()
}

/// What `register` takes: the verifier's calldata, i.e. the Garaga proof array with its length.
pub fn with_len(raw: Span<felt252>) -> Span<felt252> {
    let mut out: Array<felt252> = array![raw.len().into()];
    out.append_span(raw);
    out.span()
}

/// The public inputs at the head of Garaga calldata: a count, then (low, high) pairs.
pub fn public_inputs(calldata: Span<felt252>) -> Span<u256> {
    let n: usize = (*calldata.at(0)).try_into().unwrap();
    let mut out: Array<u256> = array![];
    let mut i = 0;
    while i != n {
        let low: u128 = (*calldata.at(1 + 2 * i)).try_into().unwrap();
        let high: u128 = (*calldata.at(2 + 2 * i)).try_into().unwrap();
        out.append(u256 { low, high });
        i += 1;
    }
    out.span()
}

pub fn proof_date() -> u64 {
    (*public_inputs(calldata(0)).at(2)).try_into().unwrap()
}

#[derive(Drop, Copy)]
pub struct Setup {
    pub validator: IPersonhoodValidatorDispatcher,
    pub safe: IPersonhoodValidatorSafeDispatcher,
    pub root_registry: IRootRegistryDispatcher,
    pub cert_instance: IRegistryInstanceDispatcher,
    pub circuit_instance: IRegistryInstanceDispatcher,
}

pub fn deploy_instance(window: u64) -> IRegistryInstanceDispatcher {
    let class = declare("RegistryInstance").unwrap().contract_class();
    let mut args = array![];
    admin().serialize(ref args);
    oracle().serialize(ref args);
    admin().serialize(ref args); // guardian
    12_u32.serialize(ref args);
    RootValidationMode::ValidWithinWindow.serialize(ref args);
    window.serialize(ref args);
    let (address, _) = class.deploy(@args).unwrap();
    IRegistryInstanceDispatcher { contract_address: address }
}

pub fn publish_root(instance: IRegistryInstanceDispatcher, root: u256, valid_from: u64) {
    let current = instance.latest_root();
    start_cheat_caller_address(instance.contract_address, oracle());
    instance.update_root(root, current, valid_from, 100, 0);
    stop_cheat_caller_address(instance.contract_address);
}

/// Registries holding the fixture's roots (published an hour before the proof date), the
/// outer5 verifier, and a validator with the fixture's service settings. Block time is set to
/// a minute after the proof date.
pub fn setup_with(domain: felt252, scope: felt252, custom: felt252, dev_mode: bool) -> Setup {
    let pis = public_inputs(calldata(0));
    let date = proof_date();

    let cert_instance = deploy_instance(CERT_WINDOW);
    let circuit_instance = deploy_instance(CIRCUIT_WINDOW);
    publish_root(cert_instance, *pis.at(0), date - 3600);
    publish_root(circuit_instance, *pis.at(1), date - 3600);

    let rr_class = declare("RootRegistry").unwrap().contract_class();
    let mut args = array![];
    admin().serialize(ref args);
    admin().serialize(ref args);
    let (rr_address, _) = rr_class.deploy(@args).unwrap();
    let root_registry = IRootRegistryDispatcher { contract_address: rr_address };
    start_cheat_caller_address(rr_address, admin());
    root_registry.add_registry(registry_id::CERTIFICATE, cert_instance.contract_address);
    root_registry.add_registry(registry_id::CIRCUIT, circuit_instance.contract_address);
    stop_cheat_caller_address(rr_address);

    declare("UniversalECIP").unwrap();
    let verifier_class = declare("UltraKeccakZKHonkVerifier").unwrap().contract_class();
    let (verifier, _) = verifier_class.deploy(@array![]).unwrap();

    let class = declare("PersonhoodValidator").unwrap().contract_class();
    let mut args = array![];
    admin().serialize(ref args);
    rr_address.serialize(ref args);
    ba(domain).serialize(ref args);
    ba(scope).serialize(ref args);
    ba(custom).serialize(ref args);
    VALIDITY.serialize(ref args);
    REGISTRATION_TTL.serialize(ref args);
    dev_mode.serialize(ref args);
    let (address, _) = class.deploy(@args).unwrap();
    let validator = IPersonhoodValidatorDispatcher { contract_address: address };

    start_cheat_caller_address(address, admin());
    validator.set_verifier(5, verifier);
    validator.set_policy(Policy { outer_count: 5, commitments: array![*pis.at(5), 0].span() });
    stop_cheat_caller_address(address);

    start_cheat_block_timestamp_global(date + 60);
    Setup {
        validator,
        safe: IPersonhoodValidatorSafeDispatcher { contract_address: address },
        root_registry,
        cert_instance,
        circuit_instance,
    }
}

pub fn setup() -> Setup {
    setup_with(DOMAIN, SCOPE, CUSTOM_DATA, false)
}

pub fn register_as(s: Setup, account: felt252, proof: Span<felt252>) -> u256 {
    start_cheat_caller_address(s.validator.contract_address, addr(account));
    let n = s.validator.register(with_len(proof));
    stop_cheat_caller_address(s.validator.contract_address);
    n
}
