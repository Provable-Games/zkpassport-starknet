// SPDX-License-Identifier: Apache-2.0
// Ported from ZKPassport's code (Copyright © 2026 ZKPassport, Apache-2.0) and changed for
// Starknet. See NOTICE.

//! Port of ZKPassportCredentials.fuzz.t.sol (4 fuzz tests, same names in snake_case), as
//! snforge fuzz tests. `bound(x, lo, hi)` becomes `lo + x % (hi - lo + 1)`; `vm.assume` becomes
//! an early return.

use core::num::traits::Bounded;
use zkpassport_credentials::credentials::ZKPassportCredentials::Errors;
use zkpassport_credentials::interfaces::{
    IZKPassportCredentialsDispatcherTrait, IZKPassportCredentialsSafeDispatcherTrait,
};
use crate::helpers::{
    DAY, assert_reverted_with, assert_reverted_with_data, balance, create_default_policy,
    create_policy_as, creator, default_requirements, deploy_with_mocks, error_with, issue, now,
    prank, wallet, warp,
};

/// Every duration create_policy accepts must produce a live, strictly-future held_until.
#[test]
#[fuzzer(runs: 256)]
fn test_fuzz_accepted_durations_issue_live_credentials(credential_duration: u64) {
    let s = deploy_with_mocks();
    let max = s.ledger.max_credential_duration();
    let credential_duration = 1 + credential_duration % max;

    let policy_id = create_policy_as(
        s,
        creator(),
        credential_duration.into(),
        default_requirements(),
        credential_duration,
        "https://policy.example/fuzz",
        false,
        false,
        false,
        false,
    );
    issue(s, policy_id);

    assert_eq!(s.ledger.held_until(wallet(), policy_id), now() + credential_duration);
    assert_eq!(balance(s, wallet(), policy_id), 1);
}

/// Everything above MAX_CREDENTIAL_DURATION must be rejected at creation.
#[test]
#[fuzzer(runs: 256)]
fn test_fuzz_overlong_durations_are_rejected_at_creation(credential_duration: u64) {
    let s = deploy_with_mocks();
    let max = s.ledger.max_credential_duration();
    // bound(x, max + 1, u64::MAX): the range holds u64::MAX - max values.
    let credential_duration = max + 1 + credential_duration % (Bounded::<u64>::MAX - max);

    prank(s, creator());
    assert_reverted_with(
        s
            .safe
            .create_policy(
                credential_duration.into(),
                default_requirements(),
                credential_duration,
                "https://policy.example/fuzz",
                false,
                false,
                false,
                false,
            ),
        Errors::INVALID_CREDENTIAL_DURATION,
    );
}

/// Balance flips from 1 to 0 exactly at the policy's validity period boundary.
#[test]
#[fuzzer(runs: 256)]
fn test_fuzz_expiry_boundary(elapsed: u32) {
    let s = deploy_with_mocks();
    let policy_id = create_default_policy(s);
    issue(s, policy_id);

    warp(now() + elapsed.into());

    let expected_balance = if elapsed.into() <= 30 * DAY {
        1
    } else {
        0
    };
    assert_eq!(balance(s, wallet(), policy_id), expected_balance);
}

/// Any policy id that was never created reverts with PolicyNotFound.
#[test]
#[fuzzer(runs: 256)]
fn test_fuzz_unknown_policy_id_reverts(policy_id: u256) {
    let s = deploy_with_mocks();
    let known_policy_id = create_default_policy(s);
    if policy_id == known_policy_id {
        return;
    }

    assert_reverted_with_data(
        s.safe.get_policy(policy_id), error_with(Errors::POLICY_NOT_FOUND, policy_id),
    );
}
