// SPDX-License-Identifier: Apache-2.0

import {
  getOuterCircuitInputs,
  getOuterCircuitName,
  getOuterCircuitProof,
  type PackagedCircuit,
  type ProofResult,
} from "@zkpassport/utils"
import type { CircuitSource } from "./circuits.js"

/** A request error: the caller sent something we will not prove. */
export class BadRequest extends Error {}

// The three base subproofs, in the order the outer circuit takes them.
const BASE_PREFIXES = ["sig_check_dsc_", "sig_check_id_data_", "data_check_integrity_"] as const
const MAX_DISCLOSURES = 10

export type OuterJob = {
  /** e.g. outer_count_5 */
  name: string
  circuit: PackagedCircuit
  inputs: ReturnType<typeof getOuterCircuitInputs>
}

export type Subproofs = {
  /** The outer circuit that wraps them, e.g. outer_count_5 */
  outer: string
  version: string
  /** Certificate, ID data and integrity, in that order */
  base: ProofResult[]
  disclosures: ProofResult[]
}

/**
 * Check the subproofs zkPassport's SDK delivers in `fast` mode: the three base proofs
 * (certificate, ID data, integrity) and 1 to 10 disclosure proofs (age, bind, ...), all from one
 * circuits version, for an outer circuit that has a Starknet verifier.
 */
export function checkSubproofs(proofs: unknown, supported: ReadonlySet<string>): Subproofs {
  const subproofs = parseSubproofs(proofs)
  const version = subproofs[0].version!
  const base = BASE_PREFIXES.map((prefix) => {
    const found = subproofs.filter((p) => p.name!.startsWith(prefix))
    if (found.length !== 1) throw new BadRequest(`Expected one ${prefix}* subproof`)
    return found[0]
  })
  const disclosures = subproofs.filter((p) => !base.includes(p))
  if (disclosures.length < 1 || disclosures.length > MAX_DISCLOSURES) {
    throw new BadRequest(`Expected 1 to ${MAX_DISCLOSURES} disclosure subproofs`)
  }
  for (const p of disclosures) {
    if (p.name!.startsWith("outer")) throw new BadRequest("Send fast-mode subproofs, not an outer proof")
  }

  const outer = getOuterCircuitName(disclosures.length)
  if (!supported.has(outer)) {
    throw new BadRequest(`No Starknet verifier for ${outer} (have: ${[...supported].join(", ")})`)
  }
  return { outer, version, base, disclosures }
}

/** Turn checked subproofs into the inputs of the matching `outer_count_N` circuit. */
export async function buildOuterJob(subproofs: Subproofs, source: CircuitSource): Promise<OuterJob> {
  const { outer: name, version, base, disclosures } = subproofs
  const manifest = await source.manifest(version)
  const toOuter = async (p: ProofResult) => {
    const circuit = await source.packaged(p.name!, manifest)
    return getOuterCircuitProof(p, circuit, manifest)
  }
  const [csc, dsc, integrity] = await Promise.all(base.map(toOuter))
  const disclosureProofs = await Promise.all(disclosures.map(toOuter))
  const inputs = getOuterCircuitInputs(csc, dsc, integrity, disclosureProofs, manifest.root)
  const circuit = await source.packaged(name, manifest)
  if (!circuit.bytecode || !circuit.abi) throw new Error(`${name} has no bytecode in the source`)
  return { name, circuit, inputs }
}

function parseSubproofs(proofs: unknown): ProofResult[] {
  if (!Array.isArray(proofs) || proofs.length < 4 || proofs.length > 3 + MAX_DISCLOSURES) {
    throw new BadRequest(`proofs must be an array of 4 to ${3 + MAX_DISCLOSURES} subproofs`)
  }
  const parsed = proofs.map((p, i): ProofResult => {
    if (typeof p !== "object" || p === null) throw new BadRequest(`proofs[${i}] is not an object`)
    const { proof, name, version, vkeyHash, index } = p as Record<string, unknown>
    if (typeof proof !== "string" || !/^(0x)?[0-9a-fA-F]+$/.test(proof)) {
      throw new BadRequest(`proofs[${i}].proof must be hex`)
    }
    if (typeof name !== "string" || !/^[a-z0-9_]+$/.test(name)) {
      throw new BadRequest(`proofs[${i}].name is missing or invalid`)
    }
    if (typeof version !== "string" || !/^\d+\.\d+\.\d+$/.test(version)) {
      throw new BadRequest(`proofs[${i}].version is missing or invalid`)
    }
    if (vkeyHash !== undefined && typeof vkeyHash !== "string") {
      throw new BadRequest(`proofs[${i}].vkeyHash must be a string`)
    }
    return {
      proof: proof.replace(/^0x/, ""),
      name,
      version: version as ProofResult["version"],
      vkeyHash: vkeyHash as string | undefined,
      index: typeof index === "number" ? index : i,
    }
  })
  if (new Set(parsed.map((p) => p.version)).size !== 1) {
    throw new BadRequest("All subproofs must come from one circuits version")
  }
  // Disclosure order sets the order of the parameter commitments; keep the SDK's order.
  return parsed.sort((a, b) => a.index! - b.index!)
}
