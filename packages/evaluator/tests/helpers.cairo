// SPDX-License-Identifier: Apache-2.0

//! Fixtures: three outer_count_5 ZK proofs from the same test passport (zkPassport's test
//! helper, fast-mode subproofs with a salted nullifier from a mock OPRF key, our outer proof),
//! made by `scripts/fixtures/policy-age-bind.ts`. Each carries a `compare_age` proof (18 or
//! over) and a bind proof, under domain "zkpassport.id" and the scope of the test policy below:
//!
//! - `acct0`: ACCOUNT_0 on SN_SEPOLIA, no custom data;
//! - `acct1`: ACCOUNT_1 on SN_SEPOLIA, custom data "provable.games";
//! - `acct0_mainnet`: ACCOUNT_0 on SN_MAIN.
//!
//! All three share one nullifier, as one passport under one policy.

use snforge_std::fs::{FileTrait, read_txt};
use snforge_std::{
    ContractClassTrait, DeclareResultTrait, declare, start_cheat_block_timestamp_global,
    start_cheat_caller_address, start_cheat_chain_id_global, stop_cheat_caller_address,
};
use starknet::ContractAddress;
use zkpassport_credentials::interfaces::{
    IZKPassportCredentialsDispatcher, IZKPassportCredentialsDispatcherTrait,
    IZKPassportCredentialsSafeDispatcher,
};
use zkpassport_evaluator::evaluator::PolicyEvaluator::{
    IPolicyEvaluatorAdminDispatcher, IPolicyEvaluatorAdminDispatcherTrait,
};
use zkpassport_evaluator::requirements::PolicyRequirements;
use zkpassport_registry::interfaces::{
    IRegistryInstanceDispatcher, IRegistryInstanceDispatcherTrait, IRootRegistryDispatcher,
    IRootRegistryDispatcherTrait,
};
use zkpassport_registry::types::{RootValidationMode, registry_id};

pub const ACCOUNT_0: felt252 = 0x04a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f;
pub const ACCOUNT_1: felt252 = 0x0222222222222222222222222222222222222222222222222222222222222222;
pub const POLICY_OWNER: felt252 = 0x0123456789abcdef;
pub const POLICY_SALT: u256 = 1;
/// derive_policy_id(POLICY_OWNER, POLICY_SALT); the fixtures' subscope is its policy scope.
pub const POLICY_ID: u256 = 0x098a8547a7b24df00fee616c565fc0c05d9f36bc0e08aa0db776e3dea77018de;
/// zkPassport's mock OPRF key, as hashed into the fixtures.
pub const OPRF_PK_HASH: u256 = 0x134efcd147c7dbe84d675540fee7819b205e6f27ead776fac8a01a4f82dc5cbb;
pub const NULLIFIER: u256 = 0x15faa5850360933454068f83540070fbbeba3caed495a56d664800e634d77d5d;
pub const ONE_YEAR: u64 = 365 * 86400;
pub const DAY: u64 = 86400;
pub const CERT_WINDOW: u64 = 86400;
pub const CIRCUIT_WINDOW: u64 = 2592000;
pub const SALTED: u8 = 1;

pub fn addr(value: felt252) -> ContractAddress {
    value.try_into().unwrap()
}

pub fn admin() -> ContractAddress {
    addr('admin')
}

pub fn oracle() -> ContractAddress {
    addr('oracle')
}

pub fn calldata(name: felt252) -> Span<felt252> {
    let file = if name == 'acct0' {
        FileTrait::new("tests/fixtures/acct0.txt")
    } else if name == 'acct1' {
        FileTrait::new("tests/fixtures/acct1.txt")
    } else {
        FileTrait::new("tests/fixtures/acct0_mainnet.txt")
    };
    read_txt(@file).span()
}

/// `issue`'s proof data: `[outer_count, len, ...garaga_calldata, wallet, custom_data]`.
pub fn proof_data_with(
    raw: Span<felt252>, outer_count: u8, wallet: felt252, custom_data: ByteArray,
) -> Span<felt252> {
    let mut out: Array<felt252> = array![outer_count.into(), raw.len().into()];
    out.append_span(raw);
    out.append(wallet);
    custom_data.serialize(ref out);
    out.span()
}

pub fn proof_data(name: felt252) -> Span<felt252> {
    if name == 'acct1' {
        proof_data_with(calldata(name), 5, ACCOUNT_1, "provable.games")
    } else {
        proof_data_with(calldata(name), 5, ACCOUNT_0, "")
    }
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
    (*public_inputs(calldata('acct0')).at(2)).try_into().unwrap()
}

/// The policy we intend to run: 18 or over, passport chip (tier 1) only.
pub fn our_requirements() -> PolicyRequirements {
    PolicyRequirements {
        min_age: 18,
        sanctions_mode: 0,
        face_match_mode: 0,
        included_nationalities: array![],
        excluded_nationalities: array![],
        allowed_verification_methods: array![1],
    }
}

pub fn encode(r: PolicyRequirements) -> Span<felt252> {
    let mut out = array![];
    r.serialize(ref out);
    out.span()
}

#[derive(Drop, Copy)]
pub struct Setup {
    pub ledger: IZKPassportCredentialsDispatcher,
    pub safe: IZKPassportCredentialsSafeDispatcher,
    pub evaluator: ContractAddress,
    pub admin: IPolicyEvaluatorAdminDispatcher,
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

#[derive(Drop, Copy)]
pub struct Options {
    pub domain: felt252,
    pub dev_mode: bool,
    pub unique_identifier_type: u8,
    pub publish_roots: bool,
}

pub fn defaults() -> Options {
    Options {
        domain: 'zkpassport.id',
        dev_mode: false,
        unique_identifier_type: SALTED,
        publish_roots: true,
    }
}

/// Root registries holding the fixtures' roots (published an hour before the proof date), the
/// outer5 verifier, an evaluator, and a ledger with no policy yet. Chain SN_SEPOLIA, block time a
/// minute after the proof date.
pub fn deploy(o: Options) -> Setup {
    let pis = public_inputs(calldata('acct0'));
    let date = proof_date();

    let cert_instance = deploy_instance(CERT_WINDOW);
    let circuit_instance = deploy_instance(CIRCUIT_WINDOW);
    if o.publish_roots {
        publish_root(cert_instance, *pis.at(0), date - 3600);
        publish_root(circuit_instance, *pis.at(1), date - 3600);
    }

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

    let class = declare("PolicyEvaluator").unwrap().contract_class();
    let mut args = array![];
    admin().serialize(ref args);
    rr_address.serialize(ref args);
    o.dev_mode.serialize(ref args);
    o.unique_identifier_type.serialize(ref args);
    OPRF_PK_HASH.serialize(ref args);
    let (evaluator, _) = class.deploy(@args).unwrap();
    let evaluator_admin = IPolicyEvaluatorAdminDispatcher { contract_address: evaluator };
    start_cheat_caller_address(evaluator, admin());
    evaluator_admin.set_verifier(5, verifier);
    stop_cheat_caller_address(evaluator);

    let class = declare("ZKPassportCredentials").unwrap().contract_class();
    let mut args = array![];
    let mut domain: ByteArray = "";
    domain.append_word(o.domain, short_len(o.domain));
    domain.serialize(ref args);
    admin().serialize(ref args);
    evaluator.serialize(ref args);
    let (ledger, _) = class.deploy(@args).unwrap();

    start_cheat_chain_id_global('SN_SEPOLIA');
    start_cheat_block_timestamp_global(date + 60);
    Setup {
        ledger: IZKPassportCredentialsDispatcher { contract_address: ledger },
        safe: IZKPassportCredentialsSafeDispatcher { contract_address: ledger },
        evaluator,
        admin: evaluator_admin,
        root_registry,
        cert_instance,
        circuit_instance,
    }
}

fn short_len(value: felt252) -> usize {
    let mut x: u256 = value.into();
    let mut n = 0;
    while x != 0 {
        x = x / 256;
        n += 1;
    }
    n
}

/// Creates a policy as POLICY_OWNER: one wallet per passport, a year, no owner powers.
pub fn create_policy(s: Setup, salt: u256, requirements: PolicyRequirements) -> u256 {
    create_policy_with(s, salt, requirements, true)
}

pub fn create_policy_with(
    s: Setup, salt: u256, requirements: PolicyRequirements, enforce_uniqueness: bool,
) -> u256 {
    start_cheat_caller_address(s.ledger.contract_address, addr(POLICY_OWNER));
    let id = s
        .ledger
        .create_policy(
            salt,
            encode(requirements),
            ONE_YEAR,
            "ipfs://policy",
            enforce_uniqueness,
            false,
            false,
            false,
        );
    stop_cheat_caller_address(s.ledger.contract_address);
    id
}

/// Our deployment with our policy.
pub fn setup() -> Setup {
    let s = deploy(defaults());
    let id = create_policy(s, POLICY_SALT, our_requirements());
    assert_eq!(id, POLICY_ID);
    s
}

/// Anyone may submit: a relayer here.
pub fn issue(s: Setup, policy_id: u256, data: Span<felt252>) {
    start_cheat_caller_address(s.ledger.contract_address, addr('relayer'));
    s.ledger.issue(policy_id, data);
    stop_cheat_caller_address(s.ledger.contract_address);
}
