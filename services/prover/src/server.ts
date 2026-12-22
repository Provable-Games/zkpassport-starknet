// SPDX-License-Identifier: Apache-2.0

import { timingSafeEqual } from "node:crypto"
import * as http from "node:http"
import { circuitSource } from "./circuits.js"
import { loadConfig, loadVerifierKeys, type Config } from "./config.js"
import { BadRequest } from "./outer.js"
import { Prover, Queue, type ProveRequest } from "./prover.js"

/**
 * POST /prove   {proofs, wallet, chain, customData?} -> {outerCircuit, publicInputs, proofData, timings}
 * GET  /health  -> {ok, outerCircuits, queue}
 *
 * The service holds no secrets that matter to the chain: it can fail to make a proof, but it
 * cannot make one for a passport that was not scanned. The token only keeps strangers from
 * spending its CPU.
 */
export function createServer(config: Config, prover: Prover): http.Server {
  const queue = new Queue(config.maxQueue)
  const expected = Buffer.from(`Bearer ${config.token}`)

  const authorized = (req: http.IncomingMessage) => {
    if (config.allowNoAuth && !config.token) return true
    const got = Buffer.from(req.headers.authorization ?? "")
    return got.length === expected.length && timingSafeEqual(got, expected)
  }

  return http.createServer(async (req, res) => {
    const send = (status: number, body: unknown) => {
      res.writeHead(status, { "content-type": "application/json" })
      res.end(JSON.stringify(body))
    }
    try {
      if (req.method === "GET" && req.url === "/health") {
        return send(200, { ok: true, outerCircuits: prover.outerCircuits, queue: queue.depth })
      }
      if (req.method !== "POST" || req.url !== "/prove") return send(404, { error: "Not found" })
      if (!authorized(req)) return send(401, { error: "Unauthorized" })

      const body = await readBody(req, config.maxBodyBytes)
      if (body === undefined) return send(413, { error: "Body too large" })
      let parsed: ProveRequest
      try {
        parsed = JSON.parse(body)
      } catch {
        return send(400, { error: "Body is not JSON" })
      }
      if (typeof parsed !== "object" || parsed === null) return send(400, { error: "Body is not an object" })
      // Checked before queueing, so a bad request is refused at once instead of after its turn.
      const checked = await prover.check(parsed)
      const job = queue.run(() => prover.prove(checked))
      if (!job) return send(503, { error: "Busy, try again shortly" })
      const result = await job
      console.log(JSON.stringify({ event: "proof_generated", ...result.timings, circuit: result.outerCircuit }))
      return send(200, result)
    } catch (error) {
      if (error instanceof BadRequest) return send(400, { error: error.message })
      console.error(JSON.stringify({ event: "proof_failed", error: (error as Error).message }))
      return send(500, { error: "Proof failed" })
    }
  })
}

function readBody(req: http.IncomingMessage, limit: number): Promise<string | undefined> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = []
    let size = 0
    req.on("data", (chunk: Buffer) => {
      size += chunk.length
      if (size > limit) {
        resolve(undefined)
        req.destroy()
      } else chunks.push(chunk)
    })
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")))
    req.on("error", reject)
  })
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const config = loadConfig()
  const prover = new Prover(
    circuitSource(config.circuits, config.registryChainId),
    loadVerifierKeys(config.vkDir),
    { bb: config.bbBin, noirExecute: config.noirExecuteBin },
  )
  createServer(config, prover).listen(config.port, () => {
    console.log(JSON.stringify({ event: "listening", port: config.port, outerCircuits: prover.outerCircuits }))
  })
}
