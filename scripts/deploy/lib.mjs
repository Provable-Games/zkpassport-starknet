// SPDX-License-Identifier: Apache-2.0

import { execFileSync } from "node:child_process"
import * as fs from "node:fs"
import * as path from "node:path"
import { fileURLToPath } from "node:url"

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..")

export function env(name) {
  if (!process.env[name]) throw new Error(`${name} is required`)
  return process.env[name]
}

const starknetUrl = () => env("STARKNET_RPC_URL")

const RETRIES = 4

/** Every request here only reads, so it is safe to repeat. */
async function rpc(url, method, params) {
  for (let attempt = 1; ; attempt++) {
    let error
    let temporary
    try {
      const response = await fetch(url, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      })
      const text = await response.text()
      const body = text.startsWith("{") ? JSON.parse(text) : { error: `${response.status} ${text.slice(0, 200)}` }
      if (!body.error) return body.result
      error = JSON.stringify(body.error)
      // Public nodes limit how fast you ask.
      temporary = response.status === 429 || response.status >= 500
      temporary ||= /too (fast|many)|rate limit|limit exceeded/i.test(error)
    } catch (cause) {
      error = `${cause.message} (${cause.cause?.message ?? "no answer"})`
      temporary = true
    }
    if (!temporary || attempt === RETRIES) throw new Error(`${method}: ${error}`)
    await new Promise((resolve) => setTimeout(resolve, 1000 * attempt))
  }
}

/** Each Starknet network and the Ethereum one whose zkPassport registry it follows. */
const NETWORKS = {
  mainnet: { starknet: "0x534e5f4d41494e", ethereum: 1n },
  sepolia: { starknet: "0x534e5f5345504f4c4941", ethereum: 11155111n },
}

/** Stop unless both nodes are on `network`. */
export async function assertNetwork(network) {
  const expected = NETWORKS[network]
  if (!expected) throw new Error(`network must be mainnet or sepolia, not ${network}`)
  const starknet = await rpc(starknetUrl(), "starknet_chainId", [])
  if (BigInt(starknet) !== BigInt(expected.starknet)) {
    throw new Error(`STARKNET_RPC_URL is not Starknet ${network}: ${starknet}`)
  }
  const ethereum = await rpc(env("ETHEREUM_RPC_URL"), "eth_chainId", [])
  if (BigInt(ethereum) !== expected.ethereum) {
    throw new Error(`ETHEREUM_RPC_URL is not the Ethereum network for ${network}: ${ethereum}`)
  }
}

export const readJson = (file) => JSON.parse(fs.readFileSync(file, "utf8"))
export function writeJson(file, value) {
  fs.mkdirSync(path.dirname(path.resolve(file)), { recursive: true })
  fs.writeFileSync(file, `${JSON.stringify(value, null, 2)}\n`)
}

// ---------------------------------------------------------------------------------------------
// Starknet
// ---------------------------------------------------------------------------------------------

/** Run sncast and return the last JSON object it prints. */
function sncast(args, accountArgs = ["--account", env("SNCAST_ACCOUNT"), "--wait"]) {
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
  const lines = output.split("\n").filter((line) => line.startsWith("{"))
  const results = lines.map((line) => JSON.parse(line))
  const failure = results.find((result) => result.error)
  if (failure) throw new Error(`sncast ${args[0]}: ${failure.error}`)
  return results.findLast((result) => result.command || result.type === "response") ?? results.at(-1)
}

export function declare(contractName, pkg) {
  const names = ["--contract-name", contractName, "--package", pkg]
  try {
    return sncast(["declare", ...names, "--url", starknetUrl()]).class_hash
  } catch (error) {
    if (!/already declared/i.test(error.message)) throw error
    return sncast(["utils", "class-hash", ...names], []).class_hash
  }
}

const calldataArgs = (calldata, option) => (calldata.length ? [option, ...calldata.map(String)] : [])

export function deploy(classHash, calldata) {
  const args = calldataArgs(calldata, "--constructor-calldata")
  const target = ["--class-hash", classHash, "--unique", "--url", starknetUrl()]
  return sncast(["deploy", ...target, ...args]).contract_address
}

/** Pass `limits` (see `gasLimits`) to skip sncast's own, which are its estimate plus half. */
export function invoke(address, fn, calldata, limits = []) {
  const target = ["--contract-address", address, "--function", fn, "--url", starknetUrl()]
  const args = [...limits, ...calldataArgs(calldata, "--calldata")]
  return sncast(["invoke", ...target, ...args]).transaction_hash
}

/** sncast options for at most `l2Gas`, at up to twice the latest prices. sncast needs all six. */
export async function gasLimits(l2Gas) {
  const block = await rpc(starknetUrl(), "starknet_getBlockWithTxHashes", ["latest"])
  const amounts = { l1_gas: 0, l2_gas: l2Gas, l1_data_gas: 2000 }
  return Object.entries(amounts).flatMap(([resource, amount]) => {
    const option = `--${resource.replaceAll("_", "-")}`
    const price = BigInt(block[`${resource}_price`].price_in_fri) * 2n
    return [option, String(amount), `${option}-price`, String(price)]
  })
}

/** starknet_keccak of each function's name (`sncast utils selector <name>`). */
const SELECTORS = {
  admin: "0x23ec0bb4210edd5cba85afd05127efcd2fc6a781bfed49188da1081670b22d8",
  dev_mode: "0xcc20fb1c3813d0a44a76e18db32bf034ddf2cf096357c1ee4d230d19129540",
  held_until: "0xbbb757fde98b0b0e9e93abffe5c24fa6b05672624b307dfb953cf7a61cf880",
  historical_roots: "0xb3c6b70dcd3d3c2c95b399688e3ac64e8a65737c48bc9680fb7fcb1df28b1f",
  latest_root: "0x2aad433d7a5a77eb010355c253a3d4568c02b6eff4f39c0f4aa39121ac53bfc",
  oracle: "0x1cbf5af14e0328a3cd3a734f92c3832d729d431da79b7873a62cbeebd37beb6",
  paused: "0x235723ac350a69d2a92d3703f17439cbaadf2f093a21ba5bf5f1a53eb2a14d9",
  registries: "0x1602755419c9cb08885b5f7d31f2e939a8bd264f6b282a21db7ad18a8629787",
  root_by_index: "0x256c85979f2c6127df3c84e2cdf17eaa603aa20a3cd6b09f17d36a61e1b8522",
  root_count: "0x32cb9ba9999630da1b157061e3432786d0e0be222c83df730fbff0784ddbc06",
  root_validation_mode: "0x3b57839fb4604bc52d75928e1b9c05da532a5ea1e17dff7a297aa115123a309",
  tree_height: "0x1b13f5dbfa4fcc62995de7292329e36ba65667ba05a479639b75d5cf4c0e6e4",
  validity_window_secs: "0x34acd97b6c7e4681ffc1356e3b5141902f3839764960d57020c6264fac45c23",
  verifier: "0xd69c1da829f8277e4e80945a974b3ca009835eb268c14bf9321952f1cf169e",
}

/** Call a view and return its felts as bigints. */
export async function call(address, fn, calldata = []) {
  const request = {
    contract_address: address,
    entry_point_selector: SELECTORS[fn],
    calldata: calldata.map((felt) => `0x${BigInt(felt).toString(16)}`),
  }
  return (await rpc(starknetUrl(), "starknet_call", [request, "latest"])).map(BigInt)
}

/** Whether a contract (an account, for the roles) exists at `address`. */
export async function isDeployed(address) {
  try {
    await rpc(starknetUrl(), "starknet_getClassHashAt", ["latest", address])
    return true
  } catch (error) {
    if (/contract not found/i.test(error.message)) return false
    throw error
  }
}

// starknet_keccak("PolicyCreated")
const POLICY_CREATED = 0x6a4f879cd6187144b4e0cac5c2c8df54c05d58cd17b3436880ed6107ee69bn

/** The id in the PolicyCreated event of a create_policy transaction, as the proof's scope. */
export async function createdPolicy(transactionHash) {
  const { events } = await rpc(starknetUrl(), "starknet_getTransactionReceipt", [transactionHash])
  const created = events.find((event) => BigInt(event.keys[0]) === POLICY_CREATED)
  if (!created) throw new Error(`No PolicyCreated event in ${transactionHash}`)
  const [, low, high] = created.keys.map(BigInt)
  return hex(low + (high << 128n))
}

/** A u256 as its (low, high) felts. */
export const u256 = (value) => [BigInt(value) & ((1n << 128n) - 1n), BigInt(value) >> 128n]

/** 32 bytes of hex. */
export const hex = (value) => `0x${BigInt(value).toString(16).padStart(64, "0")}`

/** Text as a serialized ByteArray: its full 31-byte words, then the rest and its length. */
export function byteArray(text) {
  const bytes = Buffer.from(text)
  const felt = (chunk) => (chunk.length ? BigInt(`0x${chunk.toString("hex")}`) : 0n)
  const words = Math.floor(bytes.length / 31)
  const full = Array.from({ length: words }, (_, i) => felt(bytes.subarray(i * 31, (i + 1) * 31)))
  const rest = bytes.subarray(words * 31)
  return [BigInt(words), ...full, felt(rest), BigInt(rest.length)]
}

// ---------------------------------------------------------------------------------------------
// zkPassport's registry on Ethereum
// ---------------------------------------------------------------------------------------------

/** zkPassport's RootRegistry, at the same address on Ethereum mainnet and Sepolia. */
const ZKPASSPORT_ROOT_REGISTRY = "0x1D0000020038d6E40E1d98e09fA1bb3A7DAA8B70"

const ETHEREUM_SELECTORS = {
  registries: "0x5d8d57a6", // registries(bytes32)
  rootCount: "0x21111bb4", // rootCount()
  rootByIndex: "0xb2df6569", // rootByIndex(uint256)
  historicalRoots: "0x1ebbb93d", // historicalRoots(bytes32)
  treeHeight: "0x01e3e915", // treeHeight()
  rootValidationMode: "0x1826f63e", // rootValidationMode()
  validityWindowSecs: "0xbd5c5cd8", // validityWindowSecs()
}

/** Call a view on Ethereum and return its 32-byte words as bigints. */
export async function ethCall(to, fn, ...args) {
  const data = ETHEREUM_SELECTORS[fn] + args.map((arg) => hex(arg).slice(2)).join("")
  const result = await rpc(env("ETHEREUM_RPC_URL"), "eth_call", [{ to, data }, "latest"])
  return result.slice(2).match(/.{64}/g).map((word) => BigInt(`0x${word}`))
}

/** The registries a proof is checked against. Their ids are the same on both chains. */
export const REGISTRIES = { certificateRegistry: 1n, circuitRegistry: 2n }

/** The address of one of zkPassport's registries on Ethereum. */
export async function zkpassportRegistry(registryId) {
  const [address] = await ethCall(ZKPASSPORT_ROOT_REGISTRY, "registries", registryId)
  return `0x${address.toString(16).padStart(40, "0")}`
}

/** Tree height, validation mode and validity window, in our constructor's order. */
export async function zkpassportSettings(registry) {
  const settings = []
  for (const fn of ["treeHeight", "rootValidationMode", "validityWindowSecs"]) {
    settings.push((await ethCall(registry, fn))[0])
  }
  return settings
}

/** One root's record: validFrom, validTo, revoked, leaves, cid and three metadata words. */
export const zkpassportRoot = (registry, root) => ethCall(registry, "historicalRoots", root)
