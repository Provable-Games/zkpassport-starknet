// SPDX-License-Identifier: Apache-2.0

import { execFile } from "node:child_process"
import * as fs from "node:fs/promises"
import * as os from "node:os"
import * as path from "node:path"
import { promisify } from "node:util"
import { deflateRawSync } from "node:zlib"
import type { OuterJob } from "./outer.js"

const run = promisify(execFile)

// noir-execute reads an artifact's debug symbols (raw-deflated, base64 JSON); none are needed.
const NO_DEBUG_SYMBOLS = deflateRawSync('{"debug_infos": []}').toString("base64")
const FIELD_MODULUS = 21888242871839275222246405745257275088548364400416034343698204186575808495617n

// noir-execute rejects field inputs at or above the BN254 modulus; the input builders can emit
// 32-byte values that are, so reduce them (acvm_js reduces them silently).
function reduceToField(_key: string, value: unknown) {
  if (typeof value !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(value)) return value
  const n = BigInt(value)
  return n < FIELD_MODULUS ? value : `0x${(n % FIELD_MODULUS).toString(16)}`
}

export type Tools = { bb: string; noirExecute: string }

export type OuterProof = {
  /** bb's proof bytes, without public inputs */
  proof: Buffer
  /** 32-byte big-endian public inputs, concatenated */
  publicInputs: Buffer
  witnessMs: number
  proveMs: number
}

/**
 * Prove an outer circuit as an UltraHonk proof with a Keccak transcript and ZK on (bb's `evm`
 * target), the flavour Garaga's `ultra_keccak_zk_honk` verifier checks, against `vk`: the key
 * our deployed verifier was generated from. The proof is verified with bb before it is returned,
 * so a circuit that does not match the key fails here, not on chain.
 */
export async function proveOuter(job: OuterJob, vk: Buffer, tools: Tools): Promise<OuterProof> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "zkp-outer-"))
  try {
    const artifact = path.join(dir, "artifact.json")
    const prover = path.join(dir, "inputs.json")
    const vkPath = path.join(dir, "vk")
    await fs.writeFile(
      artifact,
      JSON.stringify({
        noir_version: "",
        hash: "0",
        abi: job.circuit.abi,
        bytecode: job.circuit.bytecode,
        debug_symbols: NO_DEBUG_SYMBOLS,
        file_map: {},
      }),
    )
    await fs.writeFile(prover, JSON.stringify(job.inputs, reduceToField))
    await fs.writeFile(vkPath, vk)

    const t0 = Date.now()
    await run(tools.noirExecute, [
      "execute",
      "--artifact-path", artifact,
      "--prover-file", prover,
      "--output-dir", dir,
      "--witness-name", "witness",
    ], { maxBuffer: 64 * 1024 * 1024 })
    const t1 = Date.now()
    const out = path.join(dir, "out")
    await fs.mkdir(out)
    await run(tools.bb, [
      "prove", "-t", "evm",
      "-b", artifact,
      "-w", path.join(dir, "witness.gz"),
      "-k", vkPath,
      "-o", out,
    ], { maxBuffer: 64 * 1024 * 1024 })
    const t2 = Date.now()
    await run(tools.bb, [
      "verify", "-t", "evm",
      "-k", vkPath,
      "-p", path.join(out, "proof"),
      "-i", path.join(out, "public_inputs"),
    ])
    return {
      proof: await fs.readFile(path.join(out, "proof")),
      publicInputs: await fs.readFile(path.join(out, "public_inputs")),
      witnessMs: t1 - t0,
      proveMs: t2 - t1,
    }
  } finally {
    await fs.rm(dir, { recursive: true, force: true })
  }
}
