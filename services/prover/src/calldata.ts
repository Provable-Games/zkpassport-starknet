// SPDX-License-Identifier: Apache-2.0

import { getZKHonkCallData, init } from "garaga"

let ready: Promise<unknown> | undefined

/**
 * Garaga's verifier calldata for a proof: `[len, ...full_proof_with_hints]`, the serialized
 * `Span<felt252>` that `verify_ultra_keccak_zk_honk_proof` takes.
 */
export async function verifierCalldata(
  proof: Uint8Array,
  publicInputs: Uint8Array,
  vk: Uint8Array,
): Promise<bigint[]> {
  ready ??= init()
  await ready
  return getZKHonkCallData(proof, publicInputs, vk)
}

// Starknet contract addresses are below 2**251.
const ADDRESS_BOUND = 1n << 251n

/** Cairo's Serde for `ByteArray`: full 31-byte words, then the pending word and its length. */
export function serializeByteArray(text: string): bigint[] {
  const bytes = Buffer.from(text, "utf8")
  const full = Math.floor(bytes.length / 31)
  const out: bigint[] = [BigInt(full)]
  for (let i = 0; i < full; i++) out.push(beBytes(bytes.subarray(i * 31, i * 31 + 31)))
  const pending = bytes.subarray(full * 31)
  out.push(beBytes(pending), BigInt(pending.length))
  return out
}

/**
 * The `proof_data` that `ZKPassportCredentials.issue` passes to our `PolicyEvaluator`:
 * `[outer_count, ...verifier_calldata, wallet, custom_data: ByteArray]`.
 * The wallet and custom data must be the ones the bind subproof committed to; the contract
 * recomputes the commitment and refuses the proof otherwise.
 */
export function buildProofData(
  outerCount: number,
  calldata: bigint[],
  wallet: string,
  customData: string,
): bigint[] {
  const walletFelt = BigInt(wallet)
  if (walletFelt <= 0n || walletFelt >= ADDRESS_BOUND) throw new RangeError("wallet is not an address")
  if (calldata.length === 0 || calldata[0] !== BigInt(calldata.length - 1)) {
    throw new Error("verifier calldata must start with its length")
  }
  return [BigInt(outerCount), ...calldata, walletFelt, ...serializeByteArray(customData)]
}

export function splitFields(bytes: Uint8Array): string[] {
  const out: string[] = []
  for (let i = 0; i < bytes.length; i += 32) {
    out.push(`0x${Buffer.from(bytes.subarray(i, i + 32)).toString("hex")}`)
  }
  return out
}

const beBytes = (bytes: Uint8Array) =>
  bytes.length === 0 ? 0n : BigInt(`0x${Buffer.from(bytes).toString("hex")}`)
