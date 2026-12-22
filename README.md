# zkpassport-starknet

zkPassport's on-chain credentials for Starknet: a Starknet contract checks a zkPassport proof
itself, and one passport gets one wallet per policy. Status: a test copy runs on Starknet Sepolia
with mock passports. Not audited and not on mainnet. Do not use it to protect anything of value yet.

## How it fits together

1. The player's phone makes zkPassport's subproofs in "fast" mode, the SDK default. These are
   the document checks plus one proof for each requested disclosure (here: age 18 or over, and
   a bind to the wallet and chain), and they are ZK on the phone.
2. Our proof service (`services/prover`) wraps them in zkPassport's `outer_count_N` circuit as
   a ZK, Keccak-transcript proof and returns `issue`'s `proof_data`. (zkPassport's own EVM path uses the non-ZK variant. ZK on the outer proof costs ~1%
   more to verify here.)
3. Anyone submits `ZKPassportCredentials.issue(policy_id, proof_data)`. The ledger asks the
   policy's evaluator to judge the proof. `PolicyEvaluator` verifies it with a Garaga verifier
   and checks it against the policy, and the ledger issues a soulbound credential to the
   wallet the proof is bound to.
4. The registries' oracle publishes zkPassport's certificate and circuit registry roots to the
   `RegistryInstance` contracts. `RootRegistry` routes lookups to them.
5. Apps check the credential on the account that plays: `balance_of(account, policy_id)` is 1
   while it is live. The app binds the proof to the player's Game Account: the first wallet a
   passport is issued to is the only one it can ever hold the credential on, per policy.

## Packages

| Package | What it is |
| --- | --- |
| `packages/registry` | `RegistryInstance` and `RootRegistry`, ported function for function from zkPassport's `registry-contracts` (Solidity). All 87 of their Foundry tests are ported and pass, plus 21 more. |
| `packages/credentials` | `ZKPassportCredentials`, the ledger, ported from zkPassport's `onchain-credentials`: policies, `issue`, renewal, renounce, owner powers, ERC-1155 soulbound tokens. 152 of their tests are ported and pass, plus 42 more. |
| `packages/evaluator` | `PolicyEvaluator`: zkPassport's `PolicyEvaluatorV2` with a Garaga verifier in place of their `RootVerifier`. Tested end to end on real proofs. |
| `packages/poseidon2` | Poseidon2 over BN254 (Noir's `Poseidon2::hash`), written as one `core::circuit` arithmetic circuit, plus zkPassport's `bind` commitment and bound-data format. |
| `packages/verifier_outer5` | Garaga 2.0.0 verifier for zkPassport's `outer_count_5` (ZK). Generated code, with four constants rewritten so that Starknet accepts it (see Regenerating). |
| `packages/validator` | `PersonhoodValidator`, the first, single-contract design. Superseded by the ledger and evaluator; kept for its tests until the new design is reviewed. |
| `services/prover` | The proof service (TypeScript): fast-mode subproofs in, `proof_data` out, ~30 s per proof on 24 cores. Its proofs pass the evaluator's full suite, including with circuits read from zkPassport's live registry. See its README. |

## Settings

zkPassport runs one credentials ledger at `0x000C8Dbf0F3855D66f346bD969e659D93f744E4b` on Ethereum, Base, Robinhood Chain and Sepolia (`onchain-credentials/contracts/deployments/*.json`). Every chain uses the same settings, and the Starknet deployment copies them:

| Setting | Value |
| --- | --- |
| Domain | `zkpassport.id` |
| Dev mode (accept mock passports) | off |
| Nullifier type for uniqueness | salted (`unique_identifier_type` 1) |
| Proof freshness | at most 1 day old (`PROOF_FRESHNESS`) |
| Longest credential | 10 years (`MAX_CREDENTIAL_DURATION`) |
| Same passport on a second wallet | refused for that policy, permanently (renouncing does not free it) |

Everything else belongs to a policy, and the account that creates it chooses. A policy's
uniqueness and owner-power flags cannot change after it is created. zkPassport's
`CreatePolicy.s.sol` defaults to 90 days with every owner power off. Read-only checks on
2026-12-21 found no policies on Ethereum mainnet or Base yet. On Sepolia, the nine test policies
from zkPassport's dashboard all turn the owner powers on, leave uniqueness off, last 30 to 60
days and accept tier 1 only.

The Provable Games policy (what the tests create):

| Setting | Value | Why |
| --- | --- | --- |
| One wallet per passport (`enforce_uniqueness`) | on | The point of the credential |
| Owner can issue, ban, edit | all off | Nobody, us included, can grant, take away or change a credential. Bans live in each game. Stricter rules come as a new policy version |
| Credential lasts | 1 year | Re-scan the passport once a year; the same wallet renews |
| Minimum age | 18 | As the current `KycBadge`; we run prize games |
| Verification methods | `[1]`, passport chip (tier 1) | |
| Sanctions, face match, nationality lists | off | Not checked on Starknet yet (see below) |
| Policy owner | a company multisig | It can only change the metadata link or retire the policy |

## What `PolicyEvaluator.evaluate` checks

`proof_data` is `[outer_count, len, ...garaga_calldata, wallet, custom_data]`. Garaga verifies
the proof and returns its public inputs. The evaluator then checks, as `PolicyEvaluatorV2` and
zkPassport's `RootVerifier` do on EVM:

- **Registry roots.** The certificate and circuit roots were valid on the proof's date in `RootRegistry`.
- **Proof date.** Not in the future, and at most one day old.
- **Scope.** The scope hash is the ledger's domain and the subscope hash is the policy's scope (`policy_scope(policy_id)`, the id in hex), so a proof made for one policy cannot be used for another.
- **Bind.** One param commitment is the `bind` commitment of the wallet, this chain's id and the custom data (format below). The wallet that receives the credential, and the chain, therefore come from the proof; whoever submits it does not matter.
- **Nullifier type.** Under a uniqueness policy, it must be the configured type. Mock types are accepted only by an evaluator deployed with dev mode. A salted nullifier must carry zkPassport's OPRF key hash.
- **Verification method.** Only `ICAO_CHIP` (100), a passport or ID card read over NFC, and only if the policy allows it.
- **Age.** If the policy sets a minimum age, one param commitment is `compare_age`'s commitment for exactly that age with no upper bound, as `isAgeAboveOrEqual` on EVM.

`validate_requirements` runs when a policy is created. It makes zkPassport's checks (modes in
range, country lists of three uppercase letters in ascending order, known verification
methods), then refuses what this evaluator cannot check yet: sanctions, face match, nationality
lists, and any method other than the passport chip. A policy therefore never promises a check
that is not made.

The evaluator's admin (on EVM, zkPassport for their `RootVerifier`) can add verifiers for new
circuit versions, point at a new root registry and set the OPRF key hash. Dev mode and the
nullifier type are fixed at deployment.

### Bound data

`format_starknet_bound_data` lays out zkPassport's `formatBoundData`:

- tag 1, `user_address`: the Starknet address as 32 bytes, all 64 hex digits kept;
- tag 2, `chain`: the Starknet chain id's bytes without leading zeros (`SN_MAIN` 7 bytes, `SN_SEPOLIA` 10), as zkPassport encodes an EVM chain id;
- tag 3, `custom_data`: optional UTF-8, returned to the ledger and emitted with the credential.

zkPassport's SDK takes chain ids as JS numbers from a list of EVM chains, so it needs a Starknet
entry (and bigint ids) before the app can make these proofs. The test fixtures set the bytes
directly.

## Gas (snforge, Starknet 0.14 resource model)

| Step | L2 gas |
| --- | --- |
| `issue`, valid outer_count_5 proof, every check, credential minted | ~207M |
| `evaluate` called directly (no ledger) | ~200M |
| Garaga verifier execution (inside that) | ~184M |
| Two root checks (4 cross-contract calls, ~1.4M each) | ~5.6M |
| Bind commitment with address and chain (2 Poseidon2 permutations from a precomputed midstate) | ~2.3M |
| Age commitment (one Poseidon2 hash) | ~1.9M |

Those are snforge's numbers for the calls alone. A whole `issue` transaction on Starknet Sepolia,
with its calldata (~2,950 felts), costs depending on the account that submits it:

| Submitting account's class | L2 gas | At 18.8 gwei-fri (2026-12-22) |
| --- | --- | --- |
| Sierra 1.7 or newer | ~245M (simulated) | ~4.6 STRK |
| Older, such as the most common Ready (Argent) class `0x3607…927f` | ~865M (sent) | ~16.3 STRK |

Starknet prices every call under an older account by Cairo steps and builtins instead of Sierra
gas, and the verifier's modular arithmetic is dear in builtins. Anyone may submit a proof, so submit
it from an account with a new class. From an old one, a wallet that adds half to its estimate also
asks for more than the 1.21B gas a transaction may have, and is refused. The cost is paid once a
year per person and does not grow with the number of holders.

The first design, a single `PersonhoodValidator`, cost ~196M. Called directly, the evaluator
costs ~200M: the extra is the age check (~1.9M) and its typed entry point copying the ~2,950
proof felts. The ledger adds ~7M for handing the proof on through a typed interface (another
copy), minting the credential and recording the nullifier. Passing the proof through raw, as the
evaluator already does with the verifier, would save part of that.

`packages/evaluator/tests/gas_probe.cairo` holds the benchmarks.

## Deploying

[docs/deploying.md](docs/deploying.md) is a guide for anyone: the registry, the credentials contracts
or both, on Sepolia or mainnet, with who has to be trusted and what it costs.

## Test copy on Starknet Sepolia

`deployments/sepolia.json` has the addresses. It accepts mock passports, one of our accounts is
every admin and the root oracle, and its registries hold zkPassport's roots as we copied them from
their registry on Ethereum Sepolia. It proves nothing about who is a real person.

On 2026-12-22 zkPassport's mock passport got a credential there for one wallet
(`0x058979d5…890c`), through their SDK and our prover on Railway staging, and was refused for a
second wallet with `SybilDetected`.

`deployments/sepolia.config.json` is the config it was made with. Before a test, copy the roots
published since with `scripts/deploy/sync-roots.mjs`. `scripts/testnet/issue.mjs` is the test above;
`services/prover/scripts/sdk-e2e/README.md` says how to run it.

## Regenerating

- **Poseidon2 permutation:** `python3 scripts/poseidon2/gen_permutation.py`, using the constants in `scripts/poseidon2/constants.json` (from `@zkpassport/poseidon2` 0.6.2). `vectors.mjs` and `midstate.mjs` recompute the test vectors and the short-bind midstate. Run them from a zkpassport/circuits checkout with `node_modules`; the deep import paths need to point into `node_modules`.
- **Verifier:** compile `outer_count_5` from zkpassport/circuits (ca9d356) with nargo 1.0.0, write its VK with bb 6.0.0 (`-t evm`), then run `garaga gen --system ultra_keccak_zk_honk` (Garaga 2.0.0). Its VK hash equals the manifest's `outer_count_5` entry (`0x2a60f8b2…ac96`). Each `outer_count_N` needs its own verifier. Then run `python3 scripts/verifier/declarable.py fix` on its `honk_verifier_constants.cairo`: since 2026-12-03 Starknet refuses the class otherwise ("The compiled class exceeds a supported limit"), because it reads some of the constant data as an instruction. The script adds a multiple of the field's prime to those constants, so the maths is unchanged. `declarable.py check` runs the network's check on compiled classes.
- **Fixtures:** `scripts/fixtures/policy-age-bind.ts` is a variant of zkPassport's `generate-fixtures.ts`. Run it inside zkpassport/circuits with `compare_age`, `bind`, the three base circuits and `outer_count_5` compiled. It makes three outer proofs from one test passport (two wallets on Sepolia, one on mainnet) with a salted nullifier from zkPassport's mock OPRF key. `garaga calldata --format snforge` then gives `packages/evaluator/tests/fixtures/*.txt`. With `FAST_ONLY=1` it skips the outer proofs and writes the subproofs as `fast`-mode requests for `services/prover` (see its README). `outer5-two-accounts.ts` made the validator's fixtures.

## Known differences from the Solidity

- **Window underflow.** `RegistryInstance.is_root_valid` in `ValidWithinWindow` mode returns false when `timestamp < window`, where Solidity reverts. The EVM `RootRegistry` turns that revert into false, so the end result is the same.
- **Zero guardian.** A zero guardian never matches the caller in `pause`.
- **Failed registry calls.** `RootRegistry` cannot catch a failing call into a registry instance the way Solidity's try/catch does, so the whole call reverts. Our instances never panic on reads, so this only matters if a registry id points at a different kind of contract.
- **No static calls.** Starknet has no STATICCALL, so the ledger trusts the evaluator not to call back into it.
- **Requirements encoding.** Requirements are Cairo-serialized felts, not ABI bytes. Country codes are short strings (`'AUS'`).
- **Narrower types.** Timestamps, `leaves` and `root_count` are `u64`, and `tree_height` is `u32`.
- **Shorter revert strings.** Revert messages are shortened to fit a felt252.

## Open

- **Starknet in zkPassport's SDK.** The SDK and app need Starknet's chain ids for `bind`; without them no real phone can make a proof these contracts accept. `services/prover/scripts/sdk-e2e` has the SDK change as a patch, and with it the SDK already handles a 32-byte `user_address`.
- **Proof service.** `services/prover` runs on Railway staging, and its proofs from there pass the evaluator suite. There is no production deploy yet. It refuses a request whose wallet, chain or custom data is not what the phone bound.
- **Registry on Starknet.** There is no production registry yet, and it is not decided who holds its admin and oracle keys. It needs a job that publishes roots and one that checks them (`scripts/deploy/sync-roots.mjs` and `check-registry.mjs`).
- **More checks.** Sanctions, face match and nationality lists need their circuits' Poseidon2 commitments (and, for sanctions, the sanctions root) checked here before a policy can use them.

## Licence

Apache-2.0 (see `LICENSE`). Much of this repository is ported from ZKPassport's Apache-2.0
contracts and scripts; `NOTICE` lists what came from where and what changed, and each ported
file says so at its top. The Poseidon2 round constants come from `@zkpassport/poseidon2` and the
verifier in `packages/verifier_outer5` is generated by Garaga; both are MIT, with their notices
in `NOTICE`.
