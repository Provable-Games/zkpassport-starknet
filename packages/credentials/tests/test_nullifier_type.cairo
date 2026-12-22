// SPDX-License-Identifier: Apache-2.0
// Ported from ZKPassport's code (Copyright © 2026 ZKPassport, Apache-2.0) and changed for
// Starknet. See NOTICE.

//! Port of ZKPassportCredentials.nullifierType.t.sol: the 1 of its 14 tests that checks the
//! ledger (the stored `enforce_uniqueness` flag). The other 13 test PolicyEvaluatorV2's
//! nullifier-type rules and are skipped: test_evaluator_exposes_its_unique_identifier_type,
//! test_salted_policy_accepts_salted_nullifier, test_salted_policy_rejects_non_salted_nullifier,
//! test_salted_policy_rejects_hidden_nullifier,
//! test_non_salted_policy_accepts_non_salted_nullifier,
//! test_non_salted_policy_rejects_salted_nullifier,
//! test_non_unique_policy_accepts_every_real_nullifier_type,
//! test_non_unique_policy_accepts_mock_nullifier_types,
//! test_salted_policy_rejects_mock_salted_nullifier,
//! test_salted_policy_rejects_mock_non_salted_nullifier,
//! test_non_salted_policy_rejects_mock_non_salted_nullifier,
//! test_non_salted_policy_rejects_mock_salted_nullifier,
//! test_mock_salted_evaluator_matches_mock_salted_nullifier_exactly.

use zkpassport_credentials::interfaces::IZKPassportCredentialsDispatcherTrait;
use crate::helpers::{
    DAY, admin, create_default_policy, create_policy_as, creator, default_requirements,
    deploy_with_mocks, prank,
};
use crate::mock_policy_evaluator::deploy_mock_policy_evaluator;

#[test]
fn test_create_policy_stores_enforce_uniqueness() {
    // setUp(): a uniqueness policy on the first evaluator, then a second one after a swap.
    let s = deploy_with_mocks();
    let salted_policy_id = create_policy_as(
        s,
        creator(),
        21,
        default_requirements(),
        7 * DAY,
        "https://p.example/s",
        true,
        false,
        false,
        false,
    );
    let swapped = deploy_mock_policy_evaluator(s.verifier.contract_address);
    prank(s, admin());
    s.ledger.set_policy_evaluator(swapped);
    let _non_salted_policy_id = create_policy_as(
        s,
        creator(),
        22,
        default_requirements(),
        7 * DAY,
        "https://p.example/n",
        true,
        false,
        false,
        false,
    );

    assert!(s.ledger.get_policy(salted_policy_id).enforce_uniqueness);
    assert!(!s.ledger.get_policy(create_default_policy(s)).enforce_uniqueness);
}
