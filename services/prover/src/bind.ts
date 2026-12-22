// SPDX-License-Identifier: Apache-2.0

import {
  getBindParameterCommitment,
  getNumberOfPublicInputs,
  getParameterCommitmentFromDisclosureProof,
  getProofData,
  type ProofResult,
} from "@zkpassport/utils"
import { BadRequest } from "./outer.js"

/** What the player's phone was asked to bind the proof to. */
export type Bind = { wallet: string; chain: StarknetChain; customData: string }

export const STARKNET_CHAINS = ["SN_MAIN", "SN_SEPOLIA"] as const
export type StarknetChain = (typeof STARKNET_CHAINS)[number]

// The bind circuit's fixed input size; shorter data is padded with zeros.
const MAX_BOUND_BYTES = 509

export function parseBind(req: { wallet?: unknown; chain?: unknown; customData?: unknown }): Bind {
  const { wallet, chain } = req
  const customData = req.customData ?? ""
  if (typeof wallet !== "string" || !/^0x[0-9a-fA-F]{1,64}$/.test(wallet)) {
    throw new BadRequest("wallet must be a 0x-prefixed hex address")
  }
  if (BigInt(wallet) === 0n || BigInt(wallet) >= 1n << 251n) {
    throw new BadRequest("wallet is not a Starknet address")
  }
  if (!STARKNET_CHAINS.includes(chain as StarknetChain)) {
    throw new BadRequest(`chain must be one of ${STARKNET_CHAINS.join(", ")}`)
  }
  if (typeof customData !== "string") throw new BadRequest("customData must be a string")
  const bind = { wallet, chain: chain as StarknetChain, customData }
  if (boundData(bind).length > MAX_BOUND_BYTES) throw new BadRequest("customData is too long")
  return bind
}

/**
 * The bytes the bind circuit commits to, as the contract's evaluator rebuilds them: tag, 2-byte
 * length and value for the address (1), the chain id's ASCII bytes (2) and the custom data (3,
 * left out when empty).
 */
export function boundData({ wallet, chain, customData }: Bind): number[] {
  const entry = (tag: number, value: Buffer) => [tag, value.length >> 8, value.length & 0xff, ...value]
  const custom = Buffer.from(customData, "utf8")
  return [
    ...entry(1, Buffer.from(wallet.slice(2).padStart(64, "0"), "hex")),
    ...entry(2, Buffer.from(chain, "ascii")),
    ...(custom.length > 0 ? entry(3, custom) : []),
  ]
}

/**
 * Refuse a request whose bind subproof commits to anything but this wallet, chain and custom data.
 * The contract would refuse the finished proof too, but only after a full proof here and a failed
 * transaction for the player.
 */
export async function checkBind(disclosures: ProofResult[], bind: Bind): Promise<void> {
  const binds = disclosures.filter((p) => p.name === "bind")
  if (binds.length !== 1) throw new BadRequest("Expected one bind subproof")
  const { proof, name } = binds[0]
  const publicInputs = getNumberOfPublicInputs(name!)
  if (proof!.length < publicInputs * 64) throw new BadRequest("The bind subproof is too short")
  const committed = getParameterCommitmentFromDisclosureProof(getProofData(proof!, publicInputs))
  if (committed !== (await getBindParameterCommitment(boundData(bind), MAX_BOUND_BYTES))) {
    throw new BadRequest("The bind subproof is for a different wallet, chain or custom data")
  }
}
