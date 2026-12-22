// SPDX-License-Identifier: Apache-2.0

// The last part of the end-to-end test on Starknet Sepolia: takes the requests phone.ts wrote for
// two wallets with the same mock passport, has the prover make both proofs and submits them to the
// deployed contracts. The first wallet must get its credential and the second must be refused.
//
//   STARKNET_RPC_URL=… ETHEREUM_RPC_URL=… SNCAST_ACCOUNT=… PROVER_URL=… PROVER_TOKEN=… \
//     node scripts/testnet/issue.mjs <deployment.json> <phone.ts out dir>

import * as fs from "node:fs"
import * as path from "node:path"
import { assertNetwork, call, env, gasLimits, invoke, readJson, u256 } from "../deploy/lib.mjs"

const [deploymentFile, phoneDir] = process.argv.slice(2)
if (!deploymentFile || !phoneDir) {
  throw new Error("usage: node scripts/testnet/issue.mjs <deployment.json> <phone.ts out dir>")
}
const proverUrl = env("PROVER_URL")
const proverToken = env("PROVER_TOKEN")
await assertNetwork("sepolia")
const { credentials, policyId } = readJson(deploymentFile)
const heldUntil = async (wallet) =>
  (await call(credentials, "held_until", [wallet, ...u256(policyId)]))[0]

// A check costs ~223M L2 gas, but ~865M when the submitting account's class is older than Sierra
// 1.7. sncast adds half to that, which is more than the network lets a transaction ask for.
const limits = await gasLimits(1_200_000_000)

async function prove(name) {
  const request = fs.readFileSync(path.join(phoneDir, `${name}.json`), "utf8")
  const { wallet } = JSON.parse(request)
  if (await heldUntil(wallet)) throw new Error(`${name} already has a credential`)
  const response = await fetch(`${proverUrl}/prove`, {
    method: "POST",
    headers: { authorization: `Bearer ${proverToken}`, "content-type": "application/json" },
    body: request,
  })
  if (!response.ok) throw new Error(`${name}: ${response.status} ${await response.text()}`)
  const { proofData, timings } = await response.json()
  console.log(`${name}: proven in ${timings.totalMs} ms`)
  return { wallet, proofData }
}
const [a, b] = await Promise.all(["wallet_a", "wallet_b"].map(prove))

const issue = ({ proofData }) =>
  invoke(credentials, "issue", [...u256(policyId), BigInt(proofData.length), ...proofData], limits)

console.log(`wallet_a: issued in ${issue(a)}`)
const until = await heldUntil(a.wallet)
if (!until) throw new Error("wallet_a has no credential")
console.log(`wallet_a: holds it until ${new Date(Number(until) * 1000).toISOString()}`)

let refusal
try {
  issue(b)
} catch (error) {
  refusal = error.message
}
if (!refusal?.includes("SybilDetected")) throw new Error(`Expected SybilDetected, got ${refusal}`)
if (await heldUntil(b.wallet)) throw new Error("wallet_b has a credential")
console.log("wallet_b: same passport, refused with SybilDetected")
