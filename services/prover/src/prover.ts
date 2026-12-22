// SPDX-License-Identifier: Apache-2.0

import { buildProofData, splitFields, verifierCalldata } from "./calldata.js"
import type { CircuitSource } from "./circuits.js"
import { BadRequest, buildOuterJob } from "./outer.js"
import { proveOuter, type Tools } from "./prove.js"

export type ProveRequest = {
  /** The subproofs zkPassport's SDK returned in `fast` mode. */
  proofs: unknown
  /** The Starknet wallet the bind subproof committed to (hex). */
  wallet: unknown
  /** The custom data the bind subproof committed to, if any. */
  customData?: unknown
}

export type ProveResult = {
  outerCircuit: string
  /** The outer proof's public inputs, as the contract will read them. */
  publicInputs: string[]
  /** `proof_data` for `ZKPassportCredentials.issue(policy_id, proof_data)`, hex felts. */
  proofData: string[]
  timings: { witnessMs: number; proveMs: number; totalMs: number }
}

export class Prover {
  constructor(
    private readonly source: CircuitSource,
    private readonly keys: Map<string, Buffer>,
    private readonly tools: Tools,
  ) {}

  get outerCircuits(): string[] {
    return [...this.keys.keys()].sort()
  }

  async prove(req: ProveRequest): Promise<ProveResult> {
    const start = Date.now()
    if (typeof req.wallet !== "string" || !/^0x[0-9a-fA-F]{1,64}$/.test(req.wallet)) {
      throw new BadRequest("wallet must be a 0x-prefixed hex address")
    }
    if (BigInt(req.wallet) === 0n || BigInt(req.wallet) >= 1n << 251n) {
      throw new BadRequest("wallet is not a Starknet address")
    }
    const customData = req.customData ?? ""
    if (typeof customData !== "string" || Buffer.byteLength(customData) > 1000) {
      throw new BadRequest("customData must be a string of at most 1000 bytes")
    }
    const job = await buildOuterJob(req.proofs, this.source, new Set(this.keys.keys()))
    const vk = this.keys.get(job.name)!
    const outer = await proveOuter(job, vk, this.tools)
    const calldata = await verifierCalldata(outer.proof, outer.publicInputs, vk)
    const proofData = buildProofData(outerCount(job.name), calldata, req.wallet, customData)
    return {
      outerCircuit: job.name,
      publicInputs: splitFields(outer.publicInputs),
      proofData: proofData.map((f) => `0x${f.toString(16)}`),
      timings: { witnessMs: outer.witnessMs, proveMs: outer.proveMs, totalMs: Date.now() - start },
    }
  }
}

const outerCount = (name: string) => Number(/^outer_count_(\d+)$/.exec(name)![1])

/**
 * Runs one proof at a time (a proof uses every core) and refuses work beyond `maxQueue` waiting
 * requests instead of letting them pile up.
 */
export class Queue {
  private tail: Promise<unknown> = Promise.resolve()
  private waiting = 0

  constructor(private readonly maxQueue: number) {}

  get depth(): number {
    return this.waiting
  }

  run<T>(task: () => Promise<T>): Promise<T> | undefined {
    if (this.waiting >= this.maxQueue + 1) return undefined
    this.waiting++
    const result = this.tail.then(task)
    this.tail = result.catch(() => undefined).finally(() => this.waiting--)
    return result
  }
}
