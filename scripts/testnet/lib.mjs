// SPDX-License-Identifier: Apache-2.0

import { execFileSync } from "node:child_process"
import * as fs from "node:fs"
import * as path from "node:path"
import { fileURLToPath } from "node:url"

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..")
const deploymentFile = path.join(repo, "deployments", "sepolia.json")

const { STARKNET_RPC_URL, SNCAST_ACCOUNT, ETHEREUM_SEPOLIA_RPC_URL } = process.env
if (!STARKNET_RPC_URL || !SNCAST_ACCOUNT || !ETHEREUM_SEPOLIA_RPC_URL) {
  throw new Error("STARKNET_RPC_URL, SNCAST_ACCOUNT and ETHEREUM_SEPOLIA_RPC_URL are required")
}

const SN_SEPOLIA = "0x534e5f5345504f4c4941"

async function rpc(url, method, params) {
  const response = await fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  })
  const body = await response.json()
  if (body.error) throw new Error(`${method}: ${JSON.stringify(body.error)}`)
  return body.result
}

/** Both nodes must be testnets: these scripts sign with an account's key and publish roots. */
export async function assertTestnets() {
  const starknet = await rpc(STARKNET_RPC_URL, "starknet_chainId", [])
  if (starknet !== SN_SEPOLIA) throw new Error(`STARKNET_RPC_URL is not Starknet Sepolia: ${starknet}`)
  const ethereum = await rpc(ETHEREUM_SEPOLIA_RPC_URL, "eth_chainId", [])
  if (BigInt(ethereum) !== 11155111n) throw new Error(`ETHEREUM_SEPOLIA_RPC_URL is not Sepolia: ${ethereum}`)
}

/** The deployment so far, or an empty one. */
export function readDeployment() {
  return fs.existsSync(deploymentFile) ? JSON.parse(fs.readFileSync(deploymentFile, "utf8")) : {}
}

export function writeDeployment(deployment) {
  fs.mkdirSync(path.dirname(deploymentFile), { recursive: true })
  fs.writeFileSync(deploymentFile, `${JSON.stringify(deployment, null, 2)}\n`)
}

/** Run sncast and return the last JSON object it prints. */
function sncast(args, accountArgs = ["--account", SNCAST_ACCOUNT, "--wait"]) {
  let output
  try {
    output = execFileSync("sncast", ["--json", ...accountArgs, ...args], {
      cwd: repo,
      encoding: "utf8",
      maxBuffer: 1 << 26,
      stdio: ["ignore", "pipe", "pipe"],
    })
  } catch (error) {
    // The build's warnings come first; the reason is on sncast's own error line.
    const lines = `${error.stdout}\n${error.stderr}`.split("\n")
    const reasons = lines.filter((line) => line.startsWith("{") && JSON.parse(line).error)
    throw new Error(`sncast ${args[0]} failed: ${(reasons.length ? reasons : lines).join("\n")}`)
  }
  const results = output.split("\n").filter((line) => line.startsWith("{")).map((line) => JSON.parse(line))
  const failure = results.find((result) => result.error)
  if (failure) throw new Error(`sncast ${args[0]}: ${failure.error}`)
  return results.findLast((result) => result.command || result.type === "response") ?? results.at(-1)
}

const url = ["--url", STARKNET_RPC_URL]

export function declare(contractName, pkg) {
  const names = ["--contract-name", contractName, "--package", pkg]
  try {
    return sncast(["declare", ...names, ...url]).class_hash
  } catch (error) {
    if (!/already declared/i.test(error.message)) throw error
    return sncast(["utils", "class-hash", ...names], []).class_hash
  }
}

export function deploy(classHash, calldata) {
  const args = calldata.length ? ["--constructor-calldata", ...calldata.map(String)] : []
  return sncast(["deploy", "--class-hash", classHash, "--unique", ...url, ...args]).contract_address
}

/** Pass `limits` (see `gasLimits`) to skip sncast's own, which are its estimate plus half. */
export function invoke(address, fn, calldata, limits = []) {
  const args = calldata.length ? [...limits, "--calldata", ...calldata.map(String)] : limits
  return sncast(["invoke", "--contract-address", address, "--function", fn, ...url, ...args]).transaction_hash
}

/** sncast options for at most `l2Gas`, at up to twice the latest prices. sncast needs all six. */
export async function gasLimits(l2Gas) {
  const block = await rpc(STARKNET_RPC_URL, "starknet_getBlockWithTxHashes", ["latest"])
  const amounts = { l1_gas: 0, l2_gas: l2Gas, l1_data_gas: 2000 }
  return Object.entries(amounts).flatMap(([resource, amount]) => {
    const option = `--${resource.replaceAll("_", "-")}`
    const price = BigInt(block[`${resource}_price`].price_in_fri) * 2n
    return [option, String(amount), `${option}-price`, String(price)]
  })
}

/** Call a view and return its felts as bigints. */
export function call(address, fn, calldata = []) {
  const args = calldata.length ? ["--calldata", ...calldata.map(String)] : []
  const { response_raw: raw, response } = sncast(
    ["call", "--contract-address", address, "--function", fn, ...url, ...args],
    [],
  )
  return (raw ?? response).map(BigInt)
}

/** The id in the PolicyCreated event of a create_policy transaction, as the proof's scope. */
export async function createdPolicy(transactionHash) {
  const { events } = await rpc(STARKNET_RPC_URL, "starknet_getTransactionReceipt", [transactionHash])
  const { selector } = sncast(["utils", "selector", "PolicyCreated"], [])
  const created = events.find((event) => BigInt(event.keys[0]) === BigInt(selector))
  if (!created) throw new Error(`No PolicyCreated event in ${transactionHash}`)
  const [, low, high] = created.keys.map(BigInt)
  return `0x${(low + (high << 128n)).toString(16).padStart(64, "0")}`
}

/** A u256 as its (low, high) felts. */
export const u256 = (value) => [BigInt(value) & ((1n << 128n) - 1n), BigInt(value) >> 128n]

/** A ByteArray of at most 30 ASCII characters as felts. */
export function shortByteArray(text) {
  if (text.length > 30) throw new Error(`Longer than 30 characters: ${text}`)
  return [0n, BigInt(`0x${Buffer.from(text).toString("hex") || "0"}`), BigInt(text.length)]
}

const word = (value) => BigInt(value).toString(16).padStart(64, "0")

/** Call a view on Ethereum Sepolia and return its 32-byte words as bigints. */
export async function ethCall(to, selector, ...args) {
  const data = selector + args.map(word).join("")
  const result = await rpc(ETHEREUM_SEPOLIA_RPC_URL, "eth_call", [{ to, data }, "latest"])
  return result.slice(2).match(/.{64}/g).map((hex) => BigInt(`0x${hex}`))
}

/** zkPassport's RootRegistry on Ethereum Sepolia, and the selectors of what we read. */
export const ZKPASSPORT_ROOT_REGISTRY = "0x1D0000020038d6E40E1d98e09fA1bb3A7DAA8B70"
export const SELECTOR = {
  registries: "0x5d8d57a6", // registries(bytes32)
  rootCount: "0x21111bb4", // rootCount()
  rootByIndex: "0xb2df6569", // rootByIndex(uint256)
  historicalRoots: "0x1ebbb93d", // historicalRoots(bytes32)
  treeHeight: "0x01e3e915", // treeHeight()
  rootValidationMode: "0x1826f63e", // rootValidationMode()
  validityWindowSecs: "0xbd5c5cd8", // validityWindowSecs()
}

/** Registry ids shared by both chains, by the deployment's name for the instance. */
export const REGISTRIES = { certificateRegistry: 1n, circuitRegistry: 2n }

export async function zkpassportInstance(registryId) {
  const [address] = await ethCall(ZKPASSPORT_ROOT_REGISTRY, SELECTOR.registries, registryId)
  return `0x${address.toString(16).padStart(40, "0")}`
}
