// SPDX-License-Identifier: Apache-2.0

import * as fs from "node:fs"
import * as path from "node:path"
import { fileURLToPath } from "node:url"

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "..")

/** Copy the Cairo workspace to `<workDir>/repo` and return its evaluator package. */
export function copyEvaluator(workDir: string): string {
  const copy = path.join(workDir, "repo")
  fs.rmSync(copy, { recursive: true, force: true })
  fs.mkdirSync(copy, { recursive: true })
  for (const entry of ["Scarb.toml", "Scarb.lock", ".tool-versions", "packages"]) {
    fs.cpSync(path.join(repo, entry), path.join(copy, entry), {
      recursive: true,
      filter: (src) => !src.includes(`${path.sep}target`) && !src.includes(".snfoundry_cache"),
    })
  }
  return path.join(copy, "packages", "evaluator")
}

/** The verifier calldata inside `proof_data`, without its length: the Cairo helpers' fixtures. */
export function verifierPart(proofData: string[]): string[] {
  return proofData.slice(2, 2 + Number(proofData[1]))
}

export function writeFelts(file: string, felts: string[]) {
  fs.writeFileSync(file, `${felts.join("\n")}\n`)
}
