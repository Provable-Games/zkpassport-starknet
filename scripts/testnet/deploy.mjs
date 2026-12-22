// SPDX-License-Identifier: Apache-2.0

// Deploys a test copy of every contract to Starknet Sepolia, wires it up, copies zkPassport's
// Sepolia roots and creates the test policy. Each step is saved to deployments/sepolia.json, so a
// run that stops continues where it left off.
//
// The evaluator accepts mock passports (dev mode) and the deploying account is every admin and
// the root oracle. For tests only.
//
//   STARKNET_RPC_URL=… SNCAST_ACCOUNT=… ETHEREUM_SEPOLIA_RPC_URL=… node scripts/testnet/deploy.mjs <account address>

import {
  assertTestnets,
  call,
  createdPolicy,
  declare,
  deploy,
  ethCall,
  invoke,
  readDeployment,
  REGISTRIES,
  SELECTOR,
  shortByteArray,
  u256,
  writeDeployment,
  zkpassportInstance,
} from "./lib.mjs"
import { syncRoots } from "./sync-roots.mjs"

const admin = process.argv[2]
if (!admin) throw new Error("usage: node scripts/testnet/deploy.mjs <account address>")

// The domain zkPassport's SDK test requests from.
const DOMAIN = "localhost"
// zkPassport's mock passports have an unsalted nullifier.
const NOT_SALTED = 0n
const OPRF_PK_HASH = 0x134efcd147c7dbe84d675540fee7819b205e6f27ead776fac8a01a4f82dc5cbbn
const POLICY_SALT = 1n
// 18 or over, passport chip only; no sanctions, face match or nationality rules.
const REQUIREMENTS = [18n, 0n, 0n, 0n, 0n, 1n, 1n, 0n]
const ONE_YEAR = 365n * 86400n

const deployment = readDeployment()
async function step(name, run) {
  if (deployment[name] !== undefined) return
  deployment[name] = await run()
  writeDeployment(deployment)
  console.log(`${name}: ${typeof deployment[name] === "string" ? deployment[name] : "done"}`)
}

await assertTestnets()

deployment.classes ??= {}
for (const [contract, pkg] of [
  ["RegistryInstance", "zkpassport_registry"],
  ["RootRegistry", "zkpassport_registry"],
  // The verifier library-calls this class, so it only needs declaring.
  ["UniversalECIP", "zkpassport_verifier_outer5"],
  ["UltraKeccakZKHonkVerifier", "zkpassport_verifier_outer5"],
  ["PolicyEvaluator", "zkpassport_evaluator"],
  ["ZKPassportCredentials", "zkpassport_credentials"],
]) {
  if (deployment.classes[contract]) continue
  deployment.classes[contract] = declare(contract, pkg)
  writeDeployment(deployment)
  console.log(`declared ${contract}: ${deployment.classes[contract]}`)
}
const { classes } = deployment

await step("rootRegistry", () => deploy(classes.RootRegistry, [admin, admin]))
for (const [name, id] of Object.entries(REGISTRIES)) {
  await step(name, async () => {
    // The same settings as zkPassport's own registry.
    const theirs = await zkpassportInstance(id)
    const settings = []
    for (const setting of ["treeHeight", "rootValidationMode", "validityWindowSecs"]) {
      settings.push((await ethCall(theirs, SELECTOR[setting]))[0])
    }
    return deploy(classes.RegistryInstance, [admin, admin, admin, ...settings])
  })
  await step(`${name}Added`, () =>
    invoke(deployment.rootRegistry, "add_registry", [...u256(id), deployment[name]]),
  )
}
await step("verifier", () => deploy(classes.UltraKeccakZKHonkVerifier, []))
await step("evaluator", () =>
  deploy(classes.PolicyEvaluator, [admin, deployment.rootRegistry, 1n, NOT_SALTED, ...u256(OPRF_PK_HASH)]),
)
await step("verifierSet", () => invoke(deployment.evaluator, "set_verifier", [5n, deployment.verifier]))
await step("credentials", () =>
  deploy(classes.ZKPassportCredentials, [...shortByteArray(DOMAIN), admin, deployment.evaluator]),
)
await step("policyCreated", () =>
  invoke(deployment.credentials, "create_policy", [
    ...u256(POLICY_SALT),
    BigInt(REQUIREMENTS.length),
    ...REQUIREMENTS,
    ONE_YEAR,
    ...shortByteArray("ipfs://policy"),
    1n, // one wallet per passport
    0n, // no owner issuing,
    0n, // banning
    0n, // or editing
  ]),
)
await step("policyId", () => createdPolicy(deployment.policyCreated))
await syncRoots(deployment)
console.log(`domain ${DOMAIN}, dev mode ${call(deployment.evaluator, "dev_mode")[0] === 1n}`)
