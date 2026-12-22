// SPDX-License-Identifier: Apache-2.0

// Compares a deployed registry with zkPassport's on Ethereum and exits with an error if they
// differ. It only reads, so it needs no account: anyone can run it, or run it as a monitor.
//
//   STARKNET_RPC_URL=… ETHEREUM_RPC_URL=… node scripts/deploy/check-registry.mjs <deployment.json>
//
// The deployment file needs only network and rootRegistry.

import {
  assertNetwork,
  call,
  ethCall,
  hex,
  readJson,
  REGISTRIES,
  u256,
  zkpassportRegistry,
  zkpassportRoot,
  zkpassportSettings,
} from "./lib.mjs"

if (!process.argv[2]) throw new Error("usage: node scripts/deploy/check-registry.mjs <deployment.json>")
const { network, rootRegistry } = readJson(process.argv[2])
await assertNetwork(network)

let problems = 0
function check(what, ours, theirs) {
  const same = String(ours) === String(theirs)
  if (!same) problems++
  console.log(`  ${same ? "ok  " : "FAIL"} ${what}: ${ours}${same ? "" : `, expected ${theirs}`}`)
}

console.log(`rootRegistry ${rootRegistry}`)
console.log(`  admin ${hex((await call(rootRegistry, "admin"))[0])}`)
check("paused", (await call(rootRegistry, "paused"))[0], 0n)

for (const [name, id] of Object.entries(REGISTRIES)) {
  const instance = hex((await call(rootRegistry, "registries", u256(id)))[0])
  console.log(`${name} ${instance}`)
  if (BigInt(instance) === 0n) {
    check("added to rootRegistry", "no", "yes")
    continue
  }
  const theirs = await zkpassportRegistry(id)
  console.log(`  admin ${hex((await call(instance, "admin"))[0])}`)
  console.log(`  oracle ${hex((await call(instance, "oracle"))[0])}`)
  check("paused", (await call(instance, "paused"))[0], 0n)
  const [height, mode, window] = await zkpassportSettings(theirs)
  check("tree height", (await call(instance, "tree_height"))[0], height)
  check("validation mode", (await call(instance, "root_validation_mode"))[0], mode)
  check("validity window", (await call(instance, "validity_window_secs"))[0], window)

  const [low, high] = await call(instance, "latest_root")
  const [theirCount] = await ethCall(theirs, "rootCount")
  const [theirLatest] = await ethCall(theirs, "rootByIndex", theirCount)
  check("latest root", hex(low + (high << 128n)), hex(theirLatest))

  // Every root held here must be zkPassport's, with the same dates and revocation.
  const [held] = await call(instance, "root_count")
  let different = 0
  for (let index = 1n; index <= held; index++) {
    const [rootLow, rootHigh] = await call(instance, "root_by_index", [index])
    const ours = (await call(instance, "historical_roots", [rootLow, rootHigh])).slice(0, 4)
    const record = (await zkpassportRoot(theirs, rootLow + (rootHigh << 128n))).slice(0, 4)
    if (String(ours) !== String(record)) different++
  }
  check(`roots that differ, of ${held}`, different, 0)
}
if (problems) {
  console.log(`\n${problems} problem(s)`)
  process.exit(1)
}
console.log("\nThe registry matches zkPassport's.")
