// SPDX-License-Identifier: Apache-2.0

// The phone's side of the end-to-end test. Runs with bun inside packages/e2e of a
// zkpassport-packages checkout with starknet-chain.patch applied, see README.md next to it.
//
// For each wallet: zkPassport's SDK makes a dev-mode request (18 or over, bound to a Starknet
// wallet), their bridge relay carries it to their headless app, which proves zkPassport's mock
// passport with the circuits in their live Sepolia registry and sends the proofs back. What the
// SDK hands us is written as a request for our prover.

import * as fs from "node:fs"
import * as path from "node:path"
import { createRegistryClient } from "@zkpassport/registry"
import { ZKPassport } from "@zkpassport/sdk"
import type { SupportedChain } from "@zkpassport/utils"
import { createMockPassport } from "@zkpassport/utils/mock-passports"
import { startBridgeRelay } from "../src/bridge-relay"
import { runHeadlessApp } from "../src/headless-app"

const out = process.argv[2]
if (!out) throw new Error("usage: bun phone.ts <out dir>")
fs.mkdirSync(out, { recursive: true })

const DOMAIN = "localhost"
// The policy's scope: by default derive_policy_id(POLICY_OWNER, POLICY_SALT) in the evaluator's test
// helpers. For the Sepolia deployment pass its policyId.
const POLICY_SCOPE =
  process.env.POLICY_SCOPE ?? "0x098a8547a7b24df00fee616c565fc0c05d9f36bc0e08aa0db776e3dea77018de"
const WALLETS = [
  { name: "wallet_a", wallet: "0x04a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f", customData: "" },
  { name: "wallet_b", wallet: "0x0222222222222222222222222222222222222222222222222222222222222222", customData: "provable.games" },
]

const registry = createRegistryClient("ethereum_sepolia")
const { version, root: circuitRoot } = await registry.getCircuitManifest()
const certificateRoot = await registry.getLatestCertificateRoot()
console.log(`circuits ${version}`)

const zkPassport = new ZKPassport(DOMAIN)
const relay = startBridgeRelay()
for (const { name, wallet, customData } of WALLETS) {
  const builder = await zkPassport.request({
    name: "Starknet credentials test",
    logo: "https://zkpassport.id/favicon.png",
    purpose: "End-to-end test",
    scope: POLICY_SCOPE,
    mode: "fast",
    devMode: true,
    bridgeUrl: relay.url,
  })
  const bound = builder
    .gte("age", 18)
    .bind("user_address", wallet)
    .bind("chain", "starknet_sepolia" as SupportedChain)
  const query = (customData ? bound.bind("custom_data", customData) : bound).done()
  const app = await runHeadlessApp({ query, passport: createMockPassport(), circuitVersion: version })
  const response = app.request.result()
  if (!response) throw new Error(`No success from the SDK: ${JSON.stringify(app.request.errors())}`)
  // What a website's own server does with them.
  const verified = await zkPassport.verify({
    proofs: response.proofs.map((proof) => ({ ...proof })),
    originalQuery: app.request.query,
    queryResult: response.result,
    scope: POLICY_SCOPE,
    devMode: true,
    verifierMode: "local",
  })
  if (!verified.verified) {
    throw new Error(`The SDK did not verify ${name}: ${JSON.stringify(verified.queryResultErrors)}`)
  }
  const request = { proofs: response.proofs, wallet, chain: "SN_SEPOLIA", customData }
  fs.writeFileSync(path.join(out, `${name}.json`), JSON.stringify(request))
  console.log(`${name}: SDK verified ${response.proofs.map((p) => p.name).join(", ")}`)
  app.bridge.cleanup()
}
await relay.stop()
fs.writeFileSync(path.join(out, "roots.json"), JSON.stringify({ certificateRoot, circuitRoot }))
process.exit(0)
