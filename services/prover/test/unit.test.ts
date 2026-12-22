// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict"
import * as fs from "node:fs"
import type { AddressInfo } from "node:net"
import * as path from "node:path"
import { describe, it } from "node:test"
import { fileURLToPath } from "node:url"
import { parseBind } from "../src/bind.js"
import { buildProofData, serializeByteArray, splitFields, verifierCalldata } from "../src/calldata.js"
import type { CircuitSource } from "../src/circuits.js"
import { loadConfig, loadVerifierKeys } from "../src/config.js"
import { BadRequest, checkSubproofs } from "../src/outer.js"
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

const supported = new Set(["outer_count_5"])
const sub = (name: string, version = "0.23.0") => ({ name, version, proof: "00" })
const base = [
  sub("sig_check_dsc_tbs_700_rsa_pkcs_4096_sha512"),
  sub("sig_check_id_data_tbs_700_rsa_pkcs_2048_sha256"),
  sub("data_check_integrity_sa_sha256_dg_sha256"),
]
const badRequest = (pattern: RegExp) => (e: unknown) => {
  assert.ok(e instanceof BadRequest)
  assert.match((e as Error).message, pattern)
  return true
}

describe("subproof checks", () => {
  const rejects = (proofs: unknown, pattern: RegExp) =>
    assert.throws(() => checkSubproofs(proofs, supported), badRequest(pattern))

  it("needs an array of 4 to 13 subproofs", () => {
    rejects("nope", /array/)
    rejects(base, /array/)
    rejects(Array(14).fill(sub("compare_age")), /array/)
  })
  it("checks each subproof's fields", () => {
    rejects([...base, { name: "bind", version: "0.23.0", proof: "xyz" }], /hex/)
    rejects([...base, { name: "Bind!", version: "0.23.0", proof: "00" }], /name/)
    rejects([...base, { name: "bind", version: "latest", proof: "00" }], /version/)
  })
  it("needs one of each base subproof, all from one version", () => {
    rejects([base[0], base[1], sub("compare_age"), sub("bind")], /data_check_integrity_/)
    rejects([...base, base[0], sub("bind")], /sig_check_dsc_/)
    rejects([...base, sub("compare_age", "0.22.0"), sub("bind")], /one circuits version/)
  })
  it("refuses outer proofs and sizes without a Starknet verifier", () => {
    rejects([...base, sub("outer_count_4")], /not an outer proof/)
    rejects([...base, sub("compare_age")], /No Starknet verifier for outer_count_4/)
  })
})

// A source that must never be reached: these requests are refused before proving starts.
const unreachable: CircuitSource = {
  manifest: () => assert.fail("manifest fetched"),
  packaged: () => assert.fail("circuit fetched"),
}
const vkDir = path.join(here, "..", "vk")
const newProver = () => new Prover(unreachable, loadVerifierKeys(vkDir), { bb: "bb", noirExecute: "x" })

// The evaluator's fixtures: commitments real bind subproofs made, which its Cairo tests check too.
type Case = { addr: string; chain: string; custom: string; bindCommitment: string }
const cases: Record<string, Case> = JSON.parse(
  fs.readFileSync(path.join(repo, "packages", "evaluator", "tests", "fixtures", "meta.json"), "utf8"),
).cases
/** A request whose bind subproof has this commitment (public input 4 of 8). */
const requestFor = (c: Case) => ({
  proofs: [
    ...base,
    sub("compare_age"),
    { ...sub("bind"), proof: `${"0".repeat(4 * 64)}${c.bindCommitment.slice(2).padStart(64, "0")}${"0".repeat(4 * 64)}` },
  ],
  wallet: c.addr,
  chain: c.chain,
  customData: c.custom,
})

describe("bind check", () => {
  it("accepts the wallet, chain and custom data the subproof committed to", async () => {
    for (const c of Object.values(cases)) await newProver().check(requestFor(c))
    // Leading zeros and letter case in the address do not matter.
    const short = cases.acct0.addr.replace(/^0x0/, "0x").toUpperCase().replace("0X", "0x")
    await newProver().check({ ...requestFor(cases.acct0), wallet: short })
  })

  it("refuses any other wallet, chain or custom data", async () => {
    const mismatch = badRequest(/different wallet, chain or custom data/)
    const request = requestFor(cases.acct1)
    for (const change of [
      { wallet: ACCOUNT_0 },
      { chain: "SN_MAIN" },
      { customData: "" },
      { customData: "provable.game" },
    ]) {
      await assert.rejects(newProver().check({ ...request, ...change }), mismatch)
    }
  })

  it("needs exactly one complete bind subproof", async () => {
    const request = requestFor(cases.acct0)
    const bind = request.proofs[4]
    const withDisclosures = (...d: unknown[]) => newProver().check({ ...request, proofs: [...base, ...d] })
    await assert.rejects(withDisclosures(sub("compare_age"), sub("disclose_bytes")), badRequest(/one bind/))
    await assert.rejects(withDisclosures(bind, bind), badRequest(/one bind/))
    await assert.rejects(withDisclosures(sub("compare_age"), sub("bind")), badRequest(/too short/))
  })

  it("checks the wallet, chain and custom data fields", () => {
    const ok = { wallet: ACCOUNT_0, chain: "SN_MAIN" }
    assert.equal(parseBind(ok).customData, "")
    assert.throws(() => parseBind({ ...ok, wallet: "0x0" }), badRequest(/address/))
    assert.throws(() => parseBind({ ...ok, wallet: "nope" }), badRequest(/hex/))
    assert.throws(() => parseBind({ wallet: ACCOUNT_0 }), badRequest(/chain/))
    assert.throws(() => parseBind({ ...ok, chain: "ethereum" }), badRequest(/chain/))
    // 509 bytes in all: 35 for the address, 10 for SN_MAIN, 3 for the custom data's own header.
    assert.equal(parseBind({ ...ok, customData: "a".repeat(461) }).customData.length, 461)
    assert.throws(() => parseBind({ ...ok, customData: "a".repeat(462) }), badRequest(/too long/))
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
    const config = loadConfig({ PROVER_TOKEN: "secret", VK_DIR: vkDir })
    const server = createServer(config, newProver()).listen(0)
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
      assert.equal((await post("Bearer secret", "null")).status, 400)
      const bad = await post("Bearer secret", JSON.stringify({ wallet: ACCOUNT_0, chain: "SN_MAIN", proofs: [] }))
      assert.equal(bad.status, 400)
      assert.match((await bad.json()).error, /array/)
      const wrongWallet = { ...requestFor(cases.acct1), wallet: ACCOUNT_0 }
      const refused = await post("Bearer secret", JSON.stringify(wrongWallet))
      assert.equal(refused.status, 400)
      assert.match((await refused.json()).error, /different wallet/)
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
