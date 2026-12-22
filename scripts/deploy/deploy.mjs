// SPDX-License-Identifier: Apache-2.0

// Deploys what a config file asks for: the registry, the credentials contracts, or both. See
// docs/deploying.md. Every address is saved to the deployment file as soon as it is known, so a
// run that stops continues where it left off.
//
//   STARKNET_RPC_URL=… ETHEREUM_RPC_URL=… SNCAST_ACCOUNT=… SNCAST_ADDRESS=… \
//     node scripts/deploy/deploy.mjs <config.json> <deployment.json>

import * as fs from "node:fs"
import {
  assertNetwork,
  byteArray,
  call,
  createdPolicy,
  declare,
  deploy,
  env,
  invoke,
  isDeployed,
  readJson,
  REGISTRIES,
  u256,
  writeJson,
  zkpassportRegistry,
  zkpassportSettings,
} from "./lib.mjs"

const [configFile, deploymentFile] = process.argv.slice(2)
if (!configFile || !deploymentFile) {
  throw new Error("usage: node scripts/deploy/deploy.mjs <config.json> <deployment.json>")
}
const config = readJson(configFile)
const { network, registry, credentials, policy } = config
const signer = env("SNCAST_ADDRESS")

// -- Refuse a config that would deploy something broken ----------------------------------------

if (!registry === !config.rootRegistry) {
  throw new Error("Give either registry (to deploy one) or rootRegistry (to use one)")
}
if (network === "mainnet" && credentials?.devMode !== undefined && credentials.devMode !== false) {
  throw new Error("devMode accepts mock passports, so it must be false on mainnet")
}
if (policy && !credentials) throw new Error("policy needs credentials")
await assertNetwork(network)
// Roles cannot be recovered from a wrong address, so each must be an account that exists.
for (const [role, address] of Object.entries({
  SNCAST_ADDRESS: signer,
  "registry.admin": registry?.admin,
  "registry.oracle": registry?.oracle,
  "registry.guardian": registry && BigInt(registry.guardian) !== 0n ? registry.guardian : undefined,
  "credentials.admin": credentials?.admin,
  rootRegistry: config.rootRegistry,
})) {
  if (address !== undefined && !(await isDeployed(address))) {
    throw new Error(`${role}: nothing is deployed at ${address} on ${network}`)
  }
}

// -- Steps ------------------------------------------------------------------------------------

const deployment = fs.existsSync(deploymentFile) ? readJson(deploymentFile) : { network }
if (deployment.network !== network) throw new Error(`${deploymentFile} is for ${deployment.network}`)

async function step(name, run) {
  if (deployment[name] !== undefined) return
  deployment[name] = await run()
  writeJson(deploymentFile, deployment)
  console.log(`${name}: ${deployment[name]}`)
}

async function classHash(contract, pkg) {
  deployment.classes ??= {}
  if (!deployment.classes[contract]) {
    deployment.classes[contract] = declare(contract, pkg)
    writeJson(deploymentFile, deployment)
    console.log(`class ${contract}: ${deployment.classes[contract]}`)
  }
  return deployment.classes[contract]
}

/** Point `address` at one of the contracts, or say what its admin must send. */
const pending = []
async function connect(address, fn, calldata, [view, viewCalldata], expected) {
  const [current] = await call(address, view, viewCalldata)
  if (current === BigInt(expected)) return
  const [admin] = await call(address, "admin")
  if (admin === BigInt(signer)) {
    invoke(address, fn, calldata)
    console.log(`${fn}: ${expected}`)
  } else {
    pending.push(`  ${fn} on ${address}\n    calldata: ${calldata.map(String).join(" ")}`)
  }
}

if (registry) {
  const rootRegistryClass = await classHash("RootRegistry", "zkpassport_registry")
  const instanceClass = await classHash("RegistryInstance", "zkpassport_registry")
  const { admin, oracle, guardian } = registry
  await step("rootRegistry", () => deploy(rootRegistryClass, [admin, guardian]))
  for (const [name, id] of Object.entries(REGISTRIES)) {
    await step(name, async () => {
      const settings = await zkpassportSettings(await zkpassportRegistry(id))
      return deploy(instanceClass, [admin, oracle, guardian, ...settings])
    })
    const instance = deployment[name]
    const calldata = [...u256(id), instance]
    await connect(deployment.rootRegistry, "add_registry", calldata, ["registries", u256(id)], instance)
  }
} else {
  await step("rootRegistry", () => config.rootRegistry)
}

if (credentials) {
  // The verifier library-calls this class, so it only needs declaring.
  await classHash("UniversalECIP", "zkpassport_verifier_outer5")
  const verifierClass = await classHash("UltraKeccakZKHonkVerifier", "zkpassport_verifier_outer5")
  const evaluatorClass = await classHash("PolicyEvaluator", "zkpassport_evaluator")
  const credentialsClass = await classHash("ZKPassportCredentials", "zkpassport_credentials")
  const { admin, domain, devMode, uniqueIdentifierType, oprfPkHash } = credentials
  await step("verifier", () => deploy(verifierClass, []))
  await step("evaluator", () => {
    const settings = [BigInt(devMode), uniqueIdentifierType, ...u256(oprfPkHash)]
    return deploy(evaluatorClass, [admin, deployment.rootRegistry, ...settings])
  })
  const { evaluator, verifier } = deployment
  await connect(evaluator, "set_verifier", [5n, verifier], ["verifier", [5n]], verifier)
  await step("credentials", () => deploy(credentialsClass, [...byteArray(domain), admin, evaluator]))
}

if (policy) {
  // The account that creates a policy owns it.
  await step("policyCreated", () => {
    const methods = policy.verificationMethods
    // Sanctions, face match and nationality lists stay empty: the evaluator cannot check them yet.
    const requirements = [policy.minAge, 0, 0, 0, 0, methods.length, ...methods.flatMap(u256)]
    return invoke(deployment.credentials, "create_policy", [
      ...u256(policy.salt),
      requirements.length,
      ...requirements,
      policy.credentialDays * 86400,
      ...byteArray(policy.metadataUrl),
      BigInt(policy.enforceUniqueness),
      BigInt(policy.ownerIssuable),
      BigInt(policy.ownerBannable),
      BigInt(policy.ownerEditable),
    ])
  })
  await step("policyId", () => createdPolicy(deployment.policyCreated))
}

if (pending.length) {
  console.log(`\nThe signing account is not the admin. The admin still has to call:\n${pending.join("\n")}`)
}
if (registry) console.log("\nNext, as the oracle: node scripts/deploy/sync-roots.mjs " + deploymentFile)
