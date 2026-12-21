//! zkPassport's `PolicyEvaluatorV2` for Starknet: checks a zkPassport outer proof with a Garaga
//! verifier and judges it against a policy's requirements for the `ZKPassportCredentials` ledger.

pub mod evaluator;
pub mod public_inputs;
pub mod requirements;
pub mod scope;
