// SPDX-License-Identifier: Apache-2.0
// Ported from ZKPassport's code (Copyright © 2026 ZKPassport, Apache-2.0) and changed for
// Starknet. See NOTICE.

//! `PolicyEvaluatorV2.PolicyRequirements`, Cairo-serialized into the ledger's requirements
//! felts, and the checks made when a policy is created.
//!
//! The fields are zkPassport's. Some requirements need proofs this evaluator cannot check yet
//! (sanctions, face match, nationality lists, and every verification method but the passport
//! chip). `validate` rejects them, so no policy can promise a check that is not made.

use zkpassport_poseidon2::hash;

/// `SanctionsMode` and `FaceMatchMode` in zkPassport's contracts.
pub const MODE_NONE: u8 = 0;
pub const MODE_STRICT: u8 = 2;

/// `VerificationTier.GOVERNMENT_SIGNED` and `DEVICE_ATTESTED`.
pub const TIER_GOVERNMENT_SIGNED: u256 = 1;
pub const TIER_DEVICE_ATTESTED: u256 = 2;

/// `VerificationMethod` values zkPassport defines.
pub mod method {
    pub const ICAO_CHIP: u256 = 100;
    pub const UIDAI_AADHAAR: u256 = 101;
    pub const JPKI: u256 = 102;
    pub const ISO_MDOC: u256 = 103;
    pub const ATTESTED_CAPTURE_IOS: u256 = 200;
    pub const ATTESTED_CAPTURE_ANDROID: u256 = 201;
}

/// `PROOF_TYPE_AGE` in zkPassport's circuits.
pub const PROOF_TYPE_AGE: u256 = 1;

#[derive(Drop, Serde, Clone, PartialEq, Debug)]
pub struct PolicyRequirements {
    /// The proof must commit exactly this minimum age, with no upper bound. 0 disables it.
    pub min_age: u8,
    pub sanctions_mode: u8,
    pub face_match_mode: u8,
    /// ISO 3166-1 alpha-3 codes as short strings ('AUS'), strictly ascending.
    pub included_nationalities: Array<felt252>,
    pub excluded_nationalities: Array<felt252>,
    /// Exact methods (100, 201) and/or whole tiers (1, 2). Empty accepts tier 1 only.
    pub allowed_verification_methods: Array<u256>,
}

pub mod Errors {
    pub const MALFORMED: felt252 = 'Malformed requirements';
    pub const BAD_MODE: felt252 = 'Invalid mode';
    pub const BAD_AGE: felt252 = 'Age must be below 100';
    pub const BAD_COUNTRY_LIST: felt252 = 'Invalid country list';
    pub const BAD_METHODS: felt252 = 'Invalid verification methods';
    pub const UNSUPPORTED: felt252 = 'Requirement not supported';
}

/// Decodes the requirements, panicking unless they use every felt exactly.
pub fn decode(requirements: Span<felt252>) -> PolicyRequirements {
    let mut data = requirements;
    let decoded: PolicyRequirements = Serde::deserialize(ref data).expect(Errors::MALFORMED);
    assert(data.len() == 0, Errors::MALFORMED);
    decoded
}

/// `validateRequirements`: zkPassport's checks on a well-formed policy, then the requirements
/// this evaluator cannot check yet.
pub fn validate(requirements: Span<felt252>) {
    let r = decode(requirements);
    assert(r.sanctions_mode <= MODE_STRICT && r.face_match_mode <= MODE_STRICT, Errors::BAD_MODE);
    // The age circuit only proves ages below 100.
    assert(r.min_age < 100, Errors::BAD_AGE);
    validate_country_list(r.included_nationalities.span());
    validate_country_list(r.excluded_nationalities.span());
    for entry in r.allowed_verification_methods.span() {
        assert(is_known_method(*entry), Errors::BAD_METHODS);
    }

    // Supported on Starknet so far: age and the passport chip.
    assert(r.sanctions_mode == MODE_NONE, Errors::UNSUPPORTED);
    assert(r.face_match_mode == MODE_NONE, Errors::UNSUPPORTED);
    assert(r.included_nationalities.len() == 0, Errors::UNSUPPORTED);
    assert(r.excluded_nationalities.len() == 0, Errors::UNSUPPORTED);
    for entry in r.allowed_verification_methods.span() {
        assert(
            *entry == TIER_GOVERNMENT_SIGNED || *entry == method::ICAO_CHIP, Errors::UNSUPPORTED,
        );
    }
}

/// An entry the EVM evaluator accepts: a tier, or one of the known methods.
fn is_known_method(entry: u256) -> bool {
    entry == TIER_GOVERNMENT_SIGNED
        || entry == TIER_DEVICE_ATTESTED
        || entry == method::ICAO_CHIP
        || entry == method::UIDAI_AADHAAR
        || entry == method::JPKI
        || entry == method::ISO_MDOC
        || entry == method::ATTESTED_CAPTURE_IOS
        || entry == method::ATTESTED_CAPTURE_ANDROID
}

/// Three uppercase ASCII letters each, strictly ascending (which also rules out duplicates).
fn validate_country_list(countries: Span<felt252>) {
    let mut previous: u256 = 0;
    for country in countries {
        let value: u256 = (*country).into();
        assert(value < 0x1000000, Errors::BAD_COUNTRY_LIST);
        let mut rest = value;
        let mut i: usize = 0;
        while i != 3 {
            let (q, c) = DivRem::div_rem(rest, 256);
            assert(c >= 'A' && c <= 'Z', Errors::BAD_COUNTRY_LIST);
            rest = q;
            i += 1;
        }
        assert(value > previous, Errors::BAD_COUNTRY_LIST);
        previous = value;
    }
}

/// `VerificationMethods.tierOf`.
pub fn tier_of(scheme: u256) -> u256 {
    if scheme >= 100 && scheme < 200 {
        TIER_GOVERNMENT_SIGNED
    } else if scheme >= 200 && scheme < 300 {
        TIER_DEVICE_ATTESTED
    } else {
        0
    }
}

/// `VerificationMethods.isAllowed`: an entry that is a tier stands for every method in it; an
/// empty list accepts tier 1 only.
pub fn is_method_allowed(scheme: u256, allowed: Span<u256>) -> bool {
    let tier = tier_of(scheme);
    if allowed.len() == 0 {
        return tier == TIER_GOVERNMENT_SIGNED;
    }
    for entry in allowed {
        let entry = *entry;
        if entry == scheme
            || ((entry == TIER_GOVERNMENT_SIGNED || entry == TIER_DEVICE_ATTESTED)
                && entry == tier) {
            return true;
        }
    }
    false
}

/// The standard (Poseidon2) param commitment of zkPassport's `compare_age` circuit for a
/// minimum age with no upper bound: `Poseidon2([PROOF_TYPE_AGE, 2, min_age, 0])`.
pub fn age_commitment(min_age: u8) -> u256 {
    hash(array![PROOF_TYPE_AGE, 2, min_age.into(), 0].span())
}
