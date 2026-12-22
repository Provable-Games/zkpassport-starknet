// SPDX-License-Identifier: Apache-2.0

// Our side of the end-to-end test: sends the requests phone.ts wrote to a running prover, then
// hands its answers, unchanged, to the real contracts in snforge. See README.md next to it.
//
//   PROVER_URL=<url> PROVER_TOKEN=<token> WORK_DIR=<scratch dir> \
//     node --import tsx scripts/sdk-e2e/contracts.ts <phone.ts out dir>

import { execFileSync } from "node:child_process"
import * as fs from "node:fs"
import * as path from "node:path"
import { fileURLToPath } from "node:url"
import type { ProveRequest, ProveResult } from "../../src/prover.js"
import { copyEvaluator, verifierPart, writeFelts } from "../scratch-repo.js"

const here = path.dirname(fileURLToPath(import.meta.url))
const { PROVER_URL, PROVER_TOKEN, WORK_DIR } = process.env
const phoneDir = process.argv[2]
if (!PROVER_URL || !PROVER_TOKEN || !WORK_DIR || !phoneDir) {
  throw new Error("PROVER_URL, PROVER_TOKEN, WORK_DIR and the phone.ts out dir are required")
}
const read = (name: string) => JSON.parse(fs.readFileSync(path.join(phoneDir, name), "utf8"))
const prove = (request: ProveRequest) =>
  fetch(`${PROVER_URL}/prove`, {
    method: "POST",
    headers: { authorization: `Bearer ${PROVER_TOKEN}`, "content-type": "application/json" },
    body: JSON.stringify(request),
  })

const a = read("wallet_a.json")
const b = read("wallet_b.json")

// Another player's wallet on this player's proofs is refused before any proving.
for (const change of [{ wallet: b.wallet }, { chain: "SN_MAIN" }, { customData: "x" }]) {
  const refused = await prove({ ...a, ...change })
  const { error } = (await refused.json()) as { error: string }
  if (refused.status !== 400 || !/different wallet/.test(error)) {
    throw new Error(`Expected a refusal for ${JSON.stringify(change)}, got ${refused.status} ${error}`)
  }
}
console.log("prover refuses another wallet, chain or custom data")

const evaluator = copyEvaluator(WORK_DIR)
const tests = path.join(evaluator, "tests")
const fixture = (name: string) => path.join(tests, "fixtures", name)
for (const [name, request] of Object.entries({ wallet_a: a, wallet_b: b })) {
  const response = await prove(request)
  if (!response.ok) throw new Error(`${name}: ${response.status} ${await response.text()}`)
  const result = (await response.json()) as ProveResult
  writeFelts(fixture(`sdk_${name}.txt`), result.proofData)
  // The helpers read the proof date and roots from this one.
  if (name === "wallet_a") writeFelts(fixture("acct0.txt"), verifierPart(result.proofData))
  console.log(`${name}: ${result.outerCircuit}, ${result.timings.totalMs} ms`)
}
const { certificateRoot, circuitRoot } = read("roots.json")
const limbs = (hex: string) => [BigInt(hex) & ((1n << 128n) - 1n), BigInt(hex) >> 128n]
writeFelts(
  fixture("sdk_roots.txt"),
  [certificateRoot, circuitRoot].flatMap(limbs).map((x) => `0x${x.toString(16)}`),
)
fs.copyFileSync(path.join(here, "test_sdk_e2e.cairo"), path.join(tests, "test_sdk_e2e.cairo"))
fs.appendFileSync(path.join(tests, "lib.cairo"), "mod test_sdk_e2e;\n")
execFileSync("snforge", ["test", "test_sdk_e2e"], { cwd: evaluator, stdio: "inherit" })
