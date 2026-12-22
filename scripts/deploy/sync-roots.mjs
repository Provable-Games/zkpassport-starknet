// SPDX-License-Identifier: Apache-2.0

// Brings a deployed registry up to date with zkPassport's on Ethereum: roots published since, then
// revocations. Safe to run again at any time; with nothing to do it sends nothing. The signing
// account must be the registry's oracle. An empty registry starts from the latest root.
//
//   STARKNET_RPC_URL=… ETHEREUM_RPC_URL=… SNCAST_ACCOUNT=… \
//     node scripts/deploy/sync-roots.mjs <deployment.json>

import {
  assertNetwork,
  call,
  ethCall,
  hex,
  invoke,
  readJson,
  REGISTRIES,
  u256,
  zkpassportRegistry,
  zkpassportRoot,
} from "./lib.mjs"

if (!process.argv[2]) throw new Error("usage: node scripts/deploy/sync-roots.mjs <deployment.json>")
const deployment = readJson(process.argv[2])
await assertNetwork(deployment.network)

for (const [name, id] of Object.entries(REGISTRIES)) {
  const ours = deployment[name]
  const theirs = await zkpassportRegistry(id)
  const [low, high] = await call(ours, "latest_root")
  let current = low + (high << 128n)

  // Every root since ours, oldest first.
  const missing = []
  const [count] = await ethCall(theirs, "rootCount")
  for (let index = count; index > 0n; index--) {
    const [root] = await ethCall(theirs, "rootByIndex", index)
    if (root === current) break
    missing.unshift(root)
    if (current === 0n) break
    if (index === 1n) throw new Error(`${name}: our latest root is not one of zkPassport's`)
  }
  for (const root of missing) {
    const [validFrom, , , leaves, cid, ...metadata] = await zkpassportRoot(theirs, root)
    const calldata = [u256(root), u256(current), validFrom, leaves, u256(cid), metadata.map(u256)]
    invoke(ours, "update_root_with_metadata", calldata.flat(2))
    current = root
  }

  let revocations = 0
  const [held] = await call(ours, "root_count")
  for (let index = 1n; index <= held; index++) {
    const [rootLow, rootHigh] = await call(ours, "root_by_index", [index])
    const [, , revokedHere] = await call(ours, "historical_roots", [rootLow, rootHigh])
    const [, , revokedThere] = await zkpassportRoot(theirs, rootLow + (rootHigh << 128n))
    if (revokedHere === revokedThere) continue
    invoke(ours, "set_revocation_status", [rootLow, rootHigh, revokedThere])
    revocations++
  }
  console.log(`${name}: ${missing.length} new, ${revocations} revocations changed, latest ${hex(current)}`)
}
