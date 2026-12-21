// SPDX-License-Identifier: Apache-2.0

import * as fs from "node:fs"
import * as path from "node:path"
import { fileURLToPath } from "node:url"

const here = path.dirname(fileURLToPath(import.meta.url))

export type Config = {
  port: number
  /** Bearer token callers must send. Empty only when `allowNoAuth` is set (local use). */
  token: string
  allowNoAuth: boolean
  bbBin: string
  noirExecuteBin: string
  /** "registry" to fetch circuits from zkPassport's registry, or a directory of local circuits. */
  circuits: string
  registryChainId: number
  /** Directory holding `outer_count_N.vk`: the keys our deployed Garaga verifiers were built from. */
  vkDir: string
  /** Requests allowed to wait while one proof runs. */
  maxQueue: number
  maxBodyBytes: number
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  const allowNoAuth = env.PROVER_ALLOW_NO_AUTH === "1"
  const token = env.PROVER_TOKEN ?? ""
  if (!token && !allowNoAuth) {
    throw new Error("PROVER_TOKEN is required (set PROVER_ALLOW_NO_AUTH=1 for local use only)")
  }
  return {
    port: Number(env.PORT ?? 8080),
    token,
    allowNoAuth,
    bbBin: env.BB_BIN ?? "bb",
    noirExecuteBin: env.NOIR_EXECUTE_BIN ?? "noir-execute",
    circuits: env.CIRCUITS_SOURCE ?? "registry",
    // zkPassport's own cloud prover reads circuits from the Sepolia registry for every chain.
    registryChainId: Number(env.REGISTRY_CHAIN_ID ?? 11155111),
    vkDir: env.VK_DIR ?? path.join(here, "..", "vk"),
    maxQueue: Number(env.PROVER_MAX_QUEUE ?? 4),
    maxBodyBytes: Number(env.PROVER_MAX_BODY_BYTES ?? 4 * 1024 * 1024),
  }
}

/** The outer circuits we have a verifier for, from the keys in `vkDir`. */
export function loadVerifierKeys(vkDir: string): Map<string, Buffer> {
  const keys = new Map<string, Buffer>()
  for (const file of fs.readdirSync(vkDir)) {
    const match = /^(outer_count_\d+)\.vk$/.exec(file)
    if (match) keys.set(match[1], fs.readFileSync(path.join(vkDir, file)))
  }
  if (keys.size === 0) throw new Error(`No outer_count_N.vk files in ${vkDir}`)
  return keys
}
