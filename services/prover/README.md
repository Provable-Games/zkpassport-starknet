# Proof service

Turns the proofs a player's phone makes in zkPassport's `fast` mode into the one proof the
Starknet contracts check, and returns it as ready-to-send `proof_data` for
`ZKPassportCredentials.issue(policy_id, proof_data)`.

The phone proves the passport in pieces: the certificate, the ID data, the integrity check and
one proof per disclosure (age 18+, the bind to the wallet). This service wraps them in
zkPassport's `outer_count_N` circuit as a ZK UltraHonk proof with a Keccak transcript (bb's
`evm` target), the only flavour Garaga 2.0.0 verifies. zkPassport's own SDK makes this outer
proof without ZK for EVM, so we make it here; zkPassport agreed to this on 2026-12-21.

**It holds no trust.** No passport data reaches it: only subproofs, which are ZK. It cannot
make a proof for a passport that was not scanned, and the contract checks everything again.
If it is down, players cannot verify, but nothing false can get through it. The token only stops
strangers from using its CPU.

## API

`POST /prove` with `Authorization: Bearer $PROVER_TOKEN`:

```json
{
  "proofs": [ /* the ProofResult objects zkPassport's SDK returns in fast mode */ ],
  "wallet": "0x04a1…",          // the Game Account the bind subproof committed to
  "chain": "SN_MAIN",            // or SN_SEPOLIA; the chain it committed to
  "customData": "provable.games" // the bind's custom data, "" if none
}
```

Answer:

```json
{
  "outerCircuit": "outer_count_5",
  "publicInputs": ["0x…", "…"],  // what the contract will read: roots, date, scope, nullifier…
  "proofData": ["0x5", "0xb84", "…"], // pass as issue's proof_data
  "timings": { "witnessMs": 16, "proveMs": 27799, "totalMs": 30857 }
}
```

- 400: the request is not something we can prove (wrong shape, missing subproof, mixed circuit
  versions, or no Starknet verifier for that number of disclosures), or its bind subproof is for a
  different wallet, chain or custom data. Checked at once, before the request queues for a proof.
- 503: busy. One proof runs at a time (it uses every core) and at most `PROVER_MAX_QUEUE`
  wait; retry shortly.
- 500: proving failed, for example subproofs that do not verify.

`GET /health` lists the outer circuits it can prove and the queue depth.

Only `outer_count_5` (three base proofs plus two disclosures: age and bind) has a deployed
verifier today. Other sizes need their own Garaga verifier and key in `vk/`.

## Settings

| Variable | Default | |
| --- | --- | --- |
| `PROVER_TOKEN` | required | Bearer token for `/prove` |
| `PORT` | 8080 | |
| `CIRCUITS_SOURCE` | `registry` | `registry` reads zkPassport's circuit registry; a directory path reads local circuits (tests) |
| `REGISTRY_CHAIN_ID` | 11155111 | Registry the circuits are read from; zkPassport's own prover uses Sepolia for every chain |
| `BB_BIN` | `bb` | bb **6.0.0**, the version zkPassport's 0.23.x circuits are packaged for |
| `NOIR_EXECUTE_BIN` | `noir-execute` | from Noir **1.0.0** |
| `VK_DIR` | `./vk` | `outer_count_N.vk`: the exact keys our Garaga verifiers were generated from |
| `PROVER_MAX_QUEUE` | 4 | |

Each proof takes about 30 s on 24 cores. zkPassport runs the same job on 16 vCPU machines,
reporting peak memory of about 9 GB for six subproofs. On Railway our five-subproof proofs peak at
4.5 GB; the service is capped at 16 GB.

## Running and testing

```sh
npm ci
npm test                  # unit tests (no bb needed)
PROVER_TOKEN=… npm start  # needs bb and noir-execute on PATH
npm run prove-file -- request.json result.json   # one request, no server
```

`Dockerfile` builds an image with bb 6.0.0 and noir-execute 1.0.0. Railway
builds it.

**Staging** runs on Railway: project `zkpassport-starknet-prover`, environment `staging`, service
`prover`, https://prover-staging.up.railway.app. `PROVER_TOKEN` lives only in Railway. It is not
connected to GitHub, so deploy from a clean checkout:

```sh
railway up services/prover --path-as-root --project <id> --environment staging --service prover
```

It sleeps when unused. The first proof after a start takes about 65 s, because bb downloads its
setup file (CRS); later ones take about 30 s. `HARDWARE_CONCURRENCY` caps bb's threads.

**End to end.** `scripts/e2e.ts` proves three requests and runs the evaluator's whole snforge
suite on the results in a scratch copy of the repository. The requests come from
`scripts/fixtures/policy-age-bind.ts` with `FAST_ONLY=1`, which writes them in the SDK's
`fast`-mode format. They use zkPassport's mock passport.

```sh
FAST_DIR=<out>/fast WORK_DIR=<scratch> node --import tsx scripts/e2e.ts                         # local circuits
CIRCUITS_SOURCE=registry FAST_DIR=<out>/fast WORK_DIR=<scratch> node --import tsx scripts/e2e.ts # live registry
```

For the registry run, make the subproofs with the registry's circuits: the 0.23.0 `compare_age`,
`bind` and `sig_check_id_data` differ from circuits built from zkpassport/circuits `main`.
Registry's `outer_count_5` is byte-identical to the build our verifier key comes from. Both runs
passed on 2026-12-21: 39 of 39 evaluator tests on the service's proofs.

**Through zkPassport's SDK.** `scripts/sdk-e2e` runs a whole verification: zkPassport's SDK, relay
and headless app make the proofs, this service wraps them, and the contracts issue the credential.
See its [README](scripts/sdk-e2e/README.md).

## Not done yet

- **A real passport.** So far only zkPassport's mock passport has been tested. The next test is
  a real phone in `fast` mode, which needs Starknet's chain ids in zkPassport's SDK and app first
  (`scripts/sdk-e2e/starknet-chain.patch` shows the SDK change).
- **bb's `starknet` target.** It may verify more cheaply than Keccak. Garaga 2.0.0 does not
  accept it, so it is worth checking on later Garaga releases.
