// SPDX-License-Identifier: Apache-2.0
// Ported from ZKPassport's code (Copyright © 2026 ZKPassport, Apache-2.0) and changed for
// Starknet. See NOTICE.

//! Port of ZKPassportCredentials.policies.t.sol: 28 of its 33 tests, same order and names in
//! snake_case. Skipped as PolicyEvaluatorV2 schema validation (sanctions-mode enum, face match,
//! nationality lists): test_create_policy_rejects_out_of_range_sanctions_mode,
//! test_create_policy_validation_ignores_uniqueness,
//! test_create_policy_validates_both_nationality_lists,
//! test_create_policy_rejects_malformed_country_entries,
//! test_create_policy_rejects_unsorted_or_duplicate_countries.

use openzeppelin_token::erc1155::ERC1155Component;
use snforge_std::{EventSpyAssertionsTrait, spy_events};
use zkpassport_credentials::credentials::ZKPassportCredentials;
use zkpassport_credentials::credentials::ZKPassportCredentials::Errors;
use zkpassport_credentials::interfaces::{
    IZKPassportCredentialsDispatcherTrait, IZKPassportCredentialsSafeDispatcherTrait,
};
use zkpassport_credentials::logic::MAX_CREDENTIAL_DURATION;
use crate::helpers::{
    DAY, Setup, addr, admin, assert_reverted, assert_reverted_with, assert_reverted_with_data,
    balance, create_default_policy, create_policy_as, creator, default_requirements,
    deploy_credentials, deploy_with_mocks, error_with, issue, now, params, prank, requirements,
    wallet, warp,
};
use crate::mock_policy_evaluator::{
    Errors as PolicyEvaluatorErrors, SANCTIONS_NONE, SANCTIONS_STRICT, decode_requirements,
    deploy_mock_policy_evaluator,
};
use crate::mock_root_verifier::IMockRootVerifierDispatcherTrait;

/// `uint256(keccak256(abi.encode(creator, bytes32(uint256(1)))))` with `creator` the felt
/// 'creator', computed off-chain with Keccak-256 over the two 32-byte big-endian words.
const CREATOR_SALT_1_POLICY_ID: u256 =
    0x22d0a2026acc7134c00cf62e88373aba368d2fdbdedd98f62eb0cd5ea4cc7259;

/// `setUp()`: the ledger on an evaluator whose root verifier is a bare address.
fn setup() -> Setup {
    deploy_credentials(addr('verifier'))
}

fn create_editable_policy(s: Setup) -> u256 {
    create_policy_as(
        s,
        creator(),
        7,
        default_requirements(),
        30 * DAY,
        "https://policy.example/editable",
        false,
        false,
        false,
        true,
    )
}

#[test]
fn test_create_policy_derives_id_from_owner_and_salt() {
    let s = setup();
    let policy_id = create_default_policy(s);
    assert_eq!(policy_id, CREATOR_SALT_1_POLICY_ID);
}

#[test]
fn test_create_policy_stores_fields() {
    let s = setup();
    let requirements = requirements(18, SANCTIONS_STRICT, array!['PRK']);
    let policy_id = create_policy_as(
        s,
        creator(),
        0,
        requirements,
        7 * DAY,
        "https://policy.example/kyc",
        true,
        false,
        false,
        false,
    );
    let policy = s.ledger.get_policy(policy_id);
    assert_eq!(policy.owner, creator());
    assert_eq!(policy.credential_duration, 7 * DAY);
    assert!(policy.enforce_uniqueness);
    assert_eq!(policy.evaluator, s.evaluator);
    assert_eq!(policy.requirements, requirements);
    assert_eq!(policy.metadata_url, "https://policy.example/kyc");

    let decoded = decode_requirements(policy.requirements);
    assert_eq!(decoded.min_age, 18);
    assert_eq!(decoded.sanctions_mode, SANCTIONS_STRICT);
    assert_eq!(decoded.excluded_nationalities.len(), 1);
}

#[test]
fn test_create_policy_emits_event() {
    let s = setup();
    let mut spy = spy_events();
    create_default_policy(s);
    spy
        .assert_emitted(
            @array![
                (
                    s.address,
                    ZKPassportCredentials::Event::PolicyCreated(
                        ZKPassportCredentials::PolicyCreated {
                            policy_id: CREATOR_SALT_1_POLICY_ID, owner: creator(),
                        },
                    ),
                ),
            ],
        );
}

#[test]
fn test_create_policy_emits_standard_uri_event() {
    let s = setup();
    let mut spy = spy_events();
    create_default_policy(s);
    spy
        .assert_emitted(
            @array![
                (
                    s.address,
                    ZKPassportCredentials::Event::ERC1155Event(
                        ERC1155Component::Event::URI(
                            ERC1155Component::URI {
                                value: "https://policy.example/1", id: CREATOR_SALT_1_POLICY_ID,
                            },
                        ),
                    ),
                ),
            ],
        );
}

#[test]
fn test_create_policy_reverts_on_duplicate_salt() {
    let s = setup();
    create_default_policy(s);
    prank(s, creator());
    assert_reverted_with_data(
        s
            .safe
            .create_policy(
                1, default_requirements(), 30 * DAY, "other", false, false, false, false,
            ),
        error_with(Errors::POLICY_ALREADY_EXISTS, CREATOR_SALT_1_POLICY_ID),
    );
}

#[test]
fn test_same_salt_different_owners_different_ids() {
    let s = setup();
    let first = create_default_policy(s);
    let second = create_policy_as(
        s, addr('other'), 1, default_requirements(), 30 * DAY, "x", false, false, false, false,
    );
    assert!(first != second);
}

#[test]
fn test_create_policy_reverts_on_zero_credential_duration() {
    let s = setup();
    prank(s, creator());
    assert_reverted_with(
        s.safe.create_policy(0, default_requirements(), 0, "x", false, false, false, false),
        Errors::INVALID_CREDENTIAL_DURATION,
    );
}

#[test]
fn test_create_policy_rejects_duration_above_max() {
    let s = setup();
    let max = s.ledger.max_credential_duration();
    let requirements = default_requirements();

    prank(s, creator());
    assert_reverted_with(
        s.safe.create_policy(0, requirements, max + 1, "x", false, false, false, false),
        Errors::INVALID_CREDENTIAL_DURATION,
    );

    prank(s, creator());
    assert_reverted_with(
        s
            .safe
            .create_policy(
                0, requirements, core::num::traits::Bounded::MAX, "x", false, false, false, false,
            ),
        Errors::INVALID_CREDENTIAL_DURATION,
    );

    let policy_id = create_policy_as(
        s, creator(), 0, requirements, max, "x", false, false, false, false,
    );
    assert_eq!(s.ledger.get_policy(policy_id).credential_duration, max);
}

#[test]
fn test_policy_keeps_its_creation_evaluator_after_swap() {
    let s = setup();
    let policy_id = create_default_policy(s);
    let new_evaluator = deploy_mock_policy_evaluator(addr('verifier'));
    prank(s, admin());
    s.ledger.set_policy_evaluator(new_evaluator);

    assert_eq!(s.ledger.get_policy(policy_id).evaluator, s.evaluator);

    let later_policy_id = create_policy_as(
        s, creator(), 2, default_requirements(), 30 * DAY, "x", false, false, false, false,
    );
    assert_eq!(s.ledger.get_policy(later_policy_id).evaluator, new_evaluator);
}

#[test]
fn test_create_policy_rejects_malformed_requirements() {
    let s = setup();
    prank(s, creator());
    // hex"deadbeef": not a valid encoding for the evaluator's schema.
    assert_reverted(
        s
            .safe
            .create_policy(0, array![0xdeadbeef].span(), 30 * DAY, "x", false, false, false, false),
    );
}

#[test]
fn test_uri_returns_metadata_url() {
    let s = setup();
    let policy_id = create_default_policy(s);
    assert_eq!(s.metadata_uri(policy_id), "https://policy.example/1");
}

#[test]
fn test_only_policy_owner_can_set_metadata_url() {
    let s = setup();
    let policy_id = create_default_policy(s);
    prank(s, creator());
    s.ledger.set_metadata_url(policy_id, "https://policy.example/updated");
    assert_eq!(s.metadata_uri(policy_id), "https://policy.example/updated");

    prank(s, wallet());
    assert_reverted_with(
        s.safe.set_metadata_url(policy_id, "https://evil.example"), Errors::NOT_POLICY_OWNER,
    );
}

#[test]
fn test_create_policy_stores_owner_editable_flag() {
    let s = setup();
    assert!(!s.ledger.get_policy(create_default_policy(s)).owner_editable);
    assert!(s.ledger.get_policy(create_editable_policy(s)).owner_editable);
}

#[test]
fn test_set_requirements_replaces_requirements() {
    let s = setup();
    let policy_id = create_editable_policy(s);
    let updated = requirements(21, SANCTIONS_STRICT, array![]);
    prank(s, creator());
    s.ledger.set_requirements(policy_id, updated);

    assert_eq!(s.ledger.get_policy(policy_id).requirements, updated);
    let decoded = decode_requirements(s.ledger.get_policy(policy_id).requirements);
    assert_eq!(decoded.min_age, 21);
}

#[test]
fn test_set_requirements_emits_policy_requirements_changed() {
    let s = setup();
    let policy_id = create_editable_policy(s);
    let mut spy = spy_events();
    prank(s, creator());
    s.ledger.set_requirements(policy_id, default_requirements());
    spy
        .assert_emitted(
            @array![
                (
                    s.address,
                    ZKPassportCredentials::Event::PolicyRequirementsChanged(
                        ZKPassportCredentials::PolicyRequirementsChanged { policy_id },
                    ),
                ),
            ],
        );
}

#[test]
fn test_set_requirements_reverts_when_not_owner_editable() {
    let s = setup();
    let policy_id = create_default_policy(s);
    prank(s, creator());
    assert_reverted_with(
        s.safe.set_requirements(policy_id, default_requirements()), Errors::NOT_EDITABLE,
    );
}

#[test]
fn test_only_policy_owner_can_set_requirements() {
    let s = setup();
    let policy_id = create_editable_policy(s);
    prank(s, wallet());
    assert_reverted_with(
        s.safe.set_requirements(policy_id, default_requirements()), Errors::NOT_POLICY_OWNER,
    );
}

#[test]
fn test_set_requirements_validates_through_evaluator() {
    let s = setup();
    let policy_id = create_editable_policy(s);
    prank(s, creator());
    assert_reverted_with(
        s.safe.set_requirements(policy_id, requirements(0, SANCTIONS_NONE, array!['usa'])),
        PolicyEvaluatorErrors::INVALID_COUNTRY_LIST,
    );
}

#[test]
fn test_set_requirements_applies_to_subsequent_issuance() {
    let s = deploy_with_mocks();
    let policy_id = create_editable_policy(s);
    s.verifier.set_age_ok(false);
    issue(s, policy_id);

    prank(s, creator());
    s.ledger.set_requirements(policy_id, requirements(18, SANCTIONS_NONE, array![]));

    assert_reverted_with(
        s.safe.issue(policy_id, params()), PolicyEvaluatorErrors::AGE_REQUIREMENT_NOT_MET,
    );

    s.verifier.set_age_ok(true);
    issue(s, policy_id);
    assert_eq!(balance(s, wallet(), policy_id), 1);
}

#[test]
fn test_set_requirements_keeps_uniqueness_and_bindings() {
    let s = deploy_with_mocks();
    let policy_id = create_policy_as(
        s,
        creator(),
        9,
        default_requirements(),
        30 * DAY,
        "https://policy.example/editable-unique",
        true,
        false,
        false,
        true,
    );
    issue(s, policy_id);

    prank(s, creator());
    s.ledger.set_requirements(policy_id, requirements(18, SANCTIONS_NONE, array![]));
    assert!(s.ledger.get_policy(policy_id).enforce_uniqueness);

    s.verifier.set_bound_data(addr('other'), "");
    assert_reverted_with_data(
        s.safe.issue(policy_id, params()),
        error_with(Errors::SYBIL_DETECTED, s.verifier.nullifier()),
    );

    s.verifier.set_bound_data(wallet(), "");
    issue(s, policy_id);
    assert_eq!(balance(s, wallet(), policy_id), 1);
}

#[test]
fn test_set_credential_duration_stores_duration() {
    let s = setup();
    let policy_id = create_editable_policy(s);

    let mut spy = spy_events();
    prank(s, creator());
    s.ledger.set_credential_duration(policy_id, 7 * DAY);
    spy
        .assert_emitted(
            @array![
                (
                    s.address,
                    ZKPassportCredentials::Event::PolicyCredentialDurationChanged(
                        ZKPassportCredentials::PolicyCredentialDurationChanged {
                            policy_id, credential_duration: 7 * DAY,
                        },
                    ),
                ),
            ],
        );

    assert_eq!(s.ledger.get_policy(policy_id).credential_duration, 7 * DAY);
}

#[test]
fn test_set_credential_duration_applies_from_the_next_renewal() {
    let s = deploy_with_mocks();
    let policy_id = create_editable_policy(s);
    issue(s, policy_id);
    let issued_held_until = now() + 30 * DAY;

    prank(s, creator());
    s.ledger.set_credential_duration(policy_id, 7 * DAY);
    assert_eq!(s.ledger.held_until(wallet(), policy_id), issued_held_until);

    warp(now() + DAY);
    issue(s, policy_id);
    assert_eq!(s.ledger.held_until(wallet(), policy_id), now() + 7 * DAY);
}

#[test]
fn test_set_credential_duration_rejects_out_of_range_durations() {
    let s = setup();
    let policy_id = create_editable_policy(s);
    let max = s.ledger.max_credential_duration();

    prank(s, creator());
    assert_reverted_with(
        s.safe.set_credential_duration(policy_id, 0), Errors::INVALID_CREDENTIAL_DURATION,
    );

    prank(s, creator());
    assert_reverted_with(
        s.safe.set_credential_duration(policy_id, max + 1), Errors::INVALID_CREDENTIAL_DURATION,
    );

    prank(s, creator());
    s.ledger.set_credential_duration(policy_id, max);
    assert_eq!(s.ledger.get_policy(policy_id).credential_duration, MAX_CREDENTIAL_DURATION);
}

#[test]
fn test_set_credential_duration_reverts_when_not_owner_editable() {
    let s = setup();
    let policy_id = create_default_policy(s);
    prank(s, creator());
    assert_reverted_with(s.safe.set_credential_duration(policy_id, 7 * DAY), Errors::NOT_EDITABLE);
}

#[test]
fn test_only_policy_owner_can_set_credential_duration() {
    let s = setup();
    let policy_id = create_editable_policy(s);
    prank(s, wallet());
    assert_reverted_with(
        s.safe.set_credential_duration(policy_id, 7 * DAY), Errors::NOT_POLICY_OWNER,
    );
}

#[test]
fn test_set_metadata_url_emits_standard_uri_event() {
    let s = setup();
    let policy_id = create_default_policy(s);
    prank(s, creator());
    let mut spy = spy_events();
    s.ledger.set_metadata_url(policy_id, "https://policy.example/updated");
    spy
        .assert_emitted(
            @array![
                (
                    s.address,
                    ZKPassportCredentials::Event::ERC1155Event(
                        ERC1155Component::Event::URI(
                            ERC1155Component::URI {
                                value: "https://policy.example/updated", id: policy_id,
                            },
                        ),
                    ),
                ),
            ],
        );
}

#[test]
fn test_get_policy_reverts_when_unknown() {
    let s = setup();
    assert_reverted_with_data(s.safe.get_policy(123), error_with(Errors::POLICY_NOT_FOUND, 123));
}

#[test]
fn test_policy_scope_format() {
    let s = setup();
    let policy_id = create_default_policy(s);
    // Strings.toHexString(policyId, 32)
    assert_eq!(
        s.ledger.policy_scope(policy_id),
        "0x22d0a2026acc7134c00cf62e88373aba368d2fdbdedd98f62eb0cd5ea4cc7259",
    );
}

#[generate_trait]
impl SetupUriImpl of SetupUriTrait {
    fn metadata_uri(self: Setup, policy_id: u256) -> ByteArray {
        openzeppelin_interfaces::erc1155::IERC1155MetadataURIDispatcherTrait::uri(
            self.metadata, policy_id,
        )
    }
}
