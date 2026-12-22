// SPDX-License-Identifier: Apache-2.0

// End-to-end check: prove fast-mode requests with this service, then run the evaluator's
// snforge suite on the results in a scratch copy of the repository.
//
//   FAST_DIR=<dir with acct0.json, acct1.json, acct0_mainnet.json and circuits/> \
//   WORK_DIR=<scratch dir> node --import tsx scripts/e2e.ts
//
// FAST_DIR comes from `FAST_ONLY=1 scripts/fixtures/policy-age-bind.ts <out>` (out/fast).
// bb 6.0.0 and noir-execute 1.0.0 must be on PATH (or set BB_BIN / NOIR_EXECUTE_BIN).

import { execFileSync } from "node:child_process"
import * as fs from "node:fs"
import * as path from "node:path"
import { fileURLToPath } from "node:url"
import { circuitSource } from "../src/circuits.js"
import { loadConfig, loadVerifierKeys } from "../src/config.js"
import { Prover } from "../src/prover.js"

const here = path.dirname(fileURLToPath(import.meta.url))
const repo = path.resolve(here, "..", "..", "..")
const fastDir = required("FAST_DIR")
const workDir = required("WORK_DIR")

const config = loadConfig({ ...process.env, PROVER_ALLOW_NO_AUTH: "1" })
// CIRCUITS_SOURCE=registry runs against zkPassport's live registry (subproofs must come from its
// circuits); by default the local circuit set written next to the requests is used.
const source = circuitSource(process.env.CIRCUITS_SOURCE ?? path.join(fastDir, "circuits"), config.registryChainId)
const prover = new Prover(source, loadVerifierKeys(config.vkDir), {
  bb: config.bbBin,
  noirExecute: config.noirExecuteBin,
})

const copy = path.join(workDir, "repo")
fs.rmSync(copy, { recursive: true, force: true })
fs.mkdirSync(copy, { recursive: true })
for (const entry of ["Scarb.toml", "Scarb.lock", ".tool-versions", "packages"]) {
  fs.cpSync(path.join(repo, entry), path.join(copy, entry), {
    recursive: true,
    filter: (src) => !src.includes(`${path.sep}target`) && !src.includes(".snfoundry_cache"),
  })
}

for (const name of ["acct0", "acct1", "acct0_mainnet"]) {
  const request = JSON.parse(fs.readFileSync(path.join(fastDir, `${name}.json`), "utf8"))
  const result = await prover.prove(await prover.check(request))
  const data = result.proofData.map(BigInt)
  const len = Number(data[1])
  // The Cairo helper rebuilds proof_data from the verifier calldata without its length prefix.
  const raw = data.slice(2, 2 + len)
  fs.writeFileSync(
    path.join(copy, "packages", "evaluator", "tests", "fixtures", `${name}.txt`),
    `${raw.map((f) => `0x${f.toString(16)}`).join("\n")}\n`,
  )
  console.log(`${name}: ${result.outerCircuit}, ${result.timings.totalMs} ms (prove ${result.timings.proveMs} ms)`)
}

execFileSync("snforge", ["test"], { cwd: path.join(copy, "packages", "evaluator"), stdio: "inherit" })

function required(name: string): string {
  const value = process.env[name]
  if (!value) throw new Error(`${name} is required`)
  return value
}
