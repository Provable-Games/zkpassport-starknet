// SPDX-License-Identifier: Apache-2.0

// Prove one request from a file, without the HTTP server:
//   npm run prove-file -- <request.json> <result.json>
// Reads the same settings as the server (CIRCUITS_SOURCE, BB_BIN, NOIR_EXECUTE_BIN, VK_DIR).

import * as fs from "node:fs"
import { circuitSource } from "./circuits.js"
import { loadConfig, loadVerifierKeys } from "./config.js"
import { Prover } from "./prover.js"

const [input, output] = process.argv.slice(2)
if (!input || !output) {
  console.error("usage: prove-file <request.json> <result.json>")
  process.exit(2)
}
const config = loadConfig({ ...process.env, PROVER_ALLOW_NO_AUTH: "1" })
const prover = new Prover(
  circuitSource(config.circuits, config.registryChainId),
  loadVerifierKeys(config.vkDir),
  { bb: config.bbBin, noirExecute: config.noirExecuteBin },
)
const result = await prover.prove(await prover.check(JSON.parse(fs.readFileSync(input, "utf8"))))
fs.writeFileSync(output, JSON.stringify(result, null, 2))
console.log(`${result.outerCircuit}: ${result.proofData.length} felts, ${result.timings.totalMs} ms`)
