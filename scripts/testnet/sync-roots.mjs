// SPDX-License-Identifier: Apache-2.0

// Copies zkPassport's certificate and circuit roots from Ethereum Sepolia to our test registries
// on Starknet Sepolia. Run it before a test: a proof uses zkPassport's latest roots. A test
// registry holds what its oracle writes, so this copy proves nothing about who is a real person.
//
//   STARKNET_RPC_URL=… SNCAST_ACCOUNT=… ETHEREUM_SEPOLIA_RPC_URL=… node scripts/testnet/sync-roots.mjs

import { fileURLToPath } from "node:url"
import {
  assertTestnets,
  call,
  ethCall,
  invoke,
  readDeployment,
  REGISTRIES,
  SELECTOR,
  u256,
  zkpassportInstance,
} from "./lib.mjs"

export async function syncRoots(deployment) {
  for (const [name, id] of Object.entries(REGISTRIES)) {
    const theirs = await zkpassportInstance(id)
    const [count] = await ethCall(theirs, SELECTOR.rootCount)
    const [low, high] = call(deployment[name], "latest_root")
    let current = low + (high << 128n)

    // Every root since ours, newest first; an empty registry starts from the latest one.
    const missing = []
    for (let index = count; index > 0n; index--) {
      const [root] = await ethCall(theirs, SELECTOR.rootByIndex, index)
      if (root === current) break
      missing.unshift(root)
      if (current === 0n) break
      if (index === 1n) throw new Error(`${name}: our latest root is not one of zkPassport's`)
    }
    for (const root of missing) {
      const [validFrom, , revoked, leaves, cid, ...metadata] = await ethCall(
        theirs,
        SELECTOR.historicalRoots,
        root,
      )
      const calldata = [u256(root), u256(current), validFrom, leaves, u256(cid), metadata.map(u256)]
      invoke(deployment[name], "update_root_with_metadata", calldata.flat(2))
      if (revoked) invoke(deployment[name], "set_revocation_status", [...u256(root), 1n])
      current = root
    }
    console.log(`${name}: ${missing.length} new, latest 0x${current.toString(16).padStart(64, "0")}`)
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  await assertTestnets()
  await syncRoots(readDeployment())
}
