# End-to-end test through zkPassport's SDK

A player's verification from request to credential, with zkPassport's code on their side and ours
on ours:

1. zkPassport's SDK makes the request a website would: 18 or over, bound to a Starknet wallet.
2. Their bridge relay carries it to their headless app, which stands in for the phone. It proves
   their mock passport with the circuits in their live Sepolia registry.
3. The SDK receives the proofs and verifies them, as a website's server would.
4. The running prover refuses the proofs for another wallet, chain or custom data, then makes the
   outer proof.
5. The real contracts (snforge) take the prover's `proofData` unchanged. The first wallet gets its
   credential, the same passport is refused for a second wallet, and a mock passport is refused
   with dev mode off. The proof's registry roots are the ones live in zkPassport's registry.

**What it does not cover.** The mobile app and a real passport, and the salted unique identifier (the headless app makes unsalted ones; the evaluator's own fixtures
use salted ones).

**`starknet-chain.patch`.** zkPassport's SDK cannot name a Starknet chain yet, so the test adds
`starknet` and `starknet_sepolia` to it. Their app needs the same change before a real phone can
make a proof our contracts accept. Starknet's chain ids do not fit in a JavaScript number, so they
are bigints, and the registry is read from Ethereum or Sepolia.

## Running it

With bun, Node, snforge and the prover running somewhere (`PROVER_URL`):

```sh
git clone https://github.com/zkpassport/zkpassport-packages && cd zkpassport-packages
git checkout 795e622 && git apply <this dir>/starknet-chain.patch
bun install --frozen-lockfile
bunx turbo run build --filter=@zkpassport/utils --filter=@zkpassport/registry --filter=@zkpassport/sdk
mkdir -p packages/e2e/scripts && cp <this dir>/phone.ts packages/e2e/scripts/
cd packages/e2e && bun scripts/phone.ts <out dir>

cd <services/prover>
PROVER_URL=… PROVER_TOKEN=… WORK_DIR=<scratch dir> \
  node --import tsx scripts/sdk-e2e/contracts.ts <out dir>
```

Passed on 2026-12-22 with the prover on Railway staging and circuits 0.23.0.

### Against the contracts on Starknet Sepolia

The same proofs, submitted to the copy in `deployments/sepolia.json`. The SDK part needs that
policy's scope, and the wallets must not hold its credential yet: they do since 2026-12-22, so
change them in `phone.ts` for another run. From the repository root, with `STARKNET_RPC_URL`,
`ETHEREUM_RPC_URL` and `SNCAST_ACCOUNT` set:

```sh
node scripts/deploy/sync-roots.mjs deployments/sepolia.json
(cd <zkpassport-packages>/packages/e2e && POLICY_SCOPE=<policyId> bun scripts/phone.ts <out dir>)
PROVER_URL=… PROVER_TOKEN=… node scripts/testnet/issue.mjs deployments/sepolia.json <out dir>
```
