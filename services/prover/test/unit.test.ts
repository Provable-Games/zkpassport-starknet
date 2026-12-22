// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict"
import * as fs from "node:fs"
import type { AddressInfo } from "node:net"
import * as path from "node:path"
import { describe, it } from "node:test"
import { fileURLToPath } from "node:url"
import { buildProofData, serializeByteArray, splitFields, verifierCalldata } from "../src/calldata.js"
import type { CircuitSource } from "../src/circuits.js"
import { loadConfig, loadVerifierKeys } from "../src/config.js"
import { BadRequest, buildOuterJob } from "../src/outer.js"
import { Prover, Queue } from "../src/prover.js"
import { createServer } from "../src/server.js"

const here = path.dirname(fileURLToPath(import.meta.url))
const repo = path.join(here, "..", "..", "..")
const ACCOUNT_0 = "0x04a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f"

describe("serializeByteArray", () => {
  it("matches Cairo's Serde for ByteArray", () => {
    assert.deepEqual(serializeByteArray(""), [0n, 0n, 0n])
    assert.deepEqual(serializeByteArray("provable.games"), [0n, 0x70726f7661626c652e67616d6573n, 14n])
    const word = "a".repeat(31)
    assert.deepEqual(serializeByteArray(word), [1n, BigInt(`0x${"61".repeat(31)}`), 0n, 0n])
    assert.deepEqual(serializeByteArray(`${word}bc`), [1n, BigInt(`0x${"61".repeat(31)}`), 0x6263n, 2n])
  })
})

describe("verifier calldata", () => {
  it("reproduces the evaluator's committed fixture for the same proof", async () => {
    const vk = fs.readFileSync(path.join(here, "..", "vk", "outer_count_5.vk"))
    const calldata = await verifierCalldata(
      fs.readFileSync(path.join(here, "fixtures", "acct0.proof")),
      fs.readFileSync(path.join(here, "fixtures", "acct0.public_inputs")),
      vk,
    )
    const fixture = fs
      .readFileSync(path.join(repo, "packages", "evaluator", "tests", "fixtures", "acct0.txt"), "utf8")
      .trim()
      .split("\n")
      .map(BigInt)
    assert.equal(calldata[0], BigInt(fixture.length))
    assert.deepEqual(calldata.slice(1), fixture)

    // The layout the Cairo test helper `proof_data_with` builds.
    const data = buildProofData(5, calldata, ACCOUNT_0, "")
    assert.deepEqual(data, [5n, BigInt(fixture.length), ...fixture, BigInt(ACCOUNT_0), 0n, 0n, 0n])
  })

  it("refuses calldata without its length prefix and bad wallets", () => {
    assert.throws(() => buildProofData(5, [5n, 2n], ACCOUNT_0, ""), /length/)
    assert.throws(() => buildProofData(5, [0n], "0x0", ""), /address/)
    assert.throws(() => buildProofData(5, [0n], `0x8${"0".repeat(63)}`, ""), /address/)
  })

  it("splits public inputs into 32-byte fields", () => {
    const pis = splitFields(fs.readFileSync(path.join(here, "fixtures", "acct0.public_inputs")))
    assert.equal(pis.length, 11) // outer_count_5: N + 6
    assert.match(pis[0], /^0x[0-9a-f]{64}$/)
  })
})

// A source that must never be reached: validation fails first.
const unreachable: CircuitSource = {
  manifest: () => assert.fail("manifest fetched"),
  packaged: () => assert.fail("circuit fetched"),
}
const supported = new Set(["outer_count_5"])
const sub = (name: string, version = "0.23.0") => ({ name, version, proof: "00" })
const base = [
  sub("sig_check_dsc_tbs_700_rsa_pkcs_4096_sha512"),
  sub("sig_check_id_data_tbs_700_rsa_pkcs_2048_sha256"),
  sub("data_check_integrity_sa_sha256_dg_sha256"),
]

describe("buildOuterJob input checks", () => {
  const rejects = (proofs: unknown, pattern: RegExp) =>
    assert.rejects(buildOuterJob(proofs, unreachable, supported), (e: unknown) => {
      assert.ok(e instanceof BadRequest)
      assert.match((e as Error).message, pattern)
      return true
    })

  it("needs an array of 4 to 13 subproofs", async () => {
    await rejects("nope", /array/)
    await rejects(base, /array/)
    await rejects(Array(14).fill(sub("compare_age")), /array/)
  })
  it("checks each subproof's fields", async () => {
    await rejects([...base, { name: "bind", version: "0.23.0", proof: "xyz" }], /hex/)
    await rejects([...base, { name: "Bind!", version: "0.23.0", proof: "00" }], /name/)
    await rejects([...base, { name: "bind", version: "latest", proof: "00" }], /version/)
  })
  it("needs one of each base subproof, all from one version", async () => {
    await rejects([base[0], base[1], sub("compare_age"), sub("bind")], /data_check_integrity_/)
    await rejects([...base, base[0], sub("bind")], /sig_check_dsc_/)
    await rejects([...base, sub("compare_age", "0.22.0"), sub("bind")], /one circuits version/)
  })
  it("refuses outer proofs and sizes without a Starknet verifier", async () => {
    await rejects([...base, sub("outer_count_4")], /not an outer proof/)
    await rejects([...base, sub("compare_age")], /No Starknet verifier for outer_count_4/)
  })
})

describe("Queue", () => {
  it("runs one task at a time and refuses beyond the queue", async () => {
    const queue = new Queue(1)
    const order: string[] = []
    let release!: () => void
    const gate = new Promise<void>((r) => (release = r))
    const first = queue.run(async () => {
      await gate
      order.push("first")
    })
    const second = queue.run(async () => order.push("second"))
    assert.ok(first && second)
    assert.equal(queue.run(async () => undefined), undefined)
    release()
    await Promise.all([first, second])
    assert.deepEqual(order, ["first", "second"])
    assert.equal(queue.depth, 0)
  })
})

describe("server", () => {
  it("needs the token, and answers health without it", async () => {
    const config = loadConfig({ PROVER_TOKEN: "secret", VK_DIR: path.join(here, "..", "vk") })
    const prover = new Prover(unreachable, loadVerifierKeys(config.vkDir), { bb: "bb", noirExecute: "x" })
    const server = createServer(config, prover).listen(0)
    await new Promise((r) => server.once("listening", r))
    const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
    try {
      const health = await fetch(`${url}/health`)
      assert.deepEqual(await health.json(), { ok: true, outerCircuits: ["outer_count_5"], queue: 0 })
      const post = (auth?: string, body = "{}") =>
        fetch(`${url}/prove`, {
          method: "POST",
          body,
          headers: auth ? { authorization: auth } : {},
        })
      assert.equal((await post()).status, 401)
      assert.equal((await post("Bearer wrong")).status, 401)
      assert.equal((await post("Bearer secret", "not json")).status, 400)
      const bad = await post("Bearer secret", JSON.stringify({ wallet: ACCOUNT_0, proofs: [] }))
      assert.equal(bad.status, 400)
      assert.match((await bad.json()).error, /array/)
      assert.equal((await fetch(`${url}/nope`)).status, 404)
    } finally {
      server.close()
    }
  })

  it("requires a token unless local use is explicit", () => {
    assert.throws(() => loadConfig({}), /PROVER_TOKEN/)
    assert.equal(loadConfig({ PROVER_ALLOW_NO_AUTH: "1" }).token, "")
  })
})
