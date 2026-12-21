// SPDX-License-Identifier: Apache-2.0

import * as fs from "node:fs"
import * as path from "node:path"
import { RegistryClient } from "@zkpassport/registry"
import type { CircuitManifest, PackagedCircuit } from "@zkpassport/utils"

/** Where subproof keys and the outer circuit come from. */
export interface CircuitSource {
  /** The circuit manifest of a circuits version, e.g. "0.23.0". */
  manifest(version: string): Promise<CircuitManifest>
  /** A circuit of that manifest, with its vkey, vkey hash, ABI and bytecode. */
  packaged(name: string, manifest: CircuitManifest): Promise<PackagedCircuit>
}

/** zkPassport's circuit registry. Circuits are immutable per manifest, so they are cached. */
export class RegistrySource implements CircuitSource {
  private readonly client: RegistryClient
  private readonly manifests = new Map<string, Promise<CircuitManifest>>()
  private readonly circuits = new Map<string, Promise<PackagedCircuit>>()

  constructor(chainId: number) {
    this.client = new RegistryClient({ chainId })
  }

  manifest(version: string): Promise<CircuitManifest> {
    return cached(this.manifests, version, () =>
      this.client.getCircuitManifest(undefined, { version }),
    )
  }

  packaged(name: string, manifest: CircuitManifest): Promise<PackagedCircuit> {
    return cached(this.circuits, `${manifest.root}:${name}`, () =>
      this.client.getPackagedCircuit(name, manifest),
    )
  }
}

/**
 * Circuits from a directory: `manifest.json` plus `<name>.json` per circuit. A subproof circuit
 * needs `name`, `vkey` (base64) and `vkey_hash`; the outer circuit needs `abi` and `bytecode`
 * (a nargo build artifact works). Used for tests with zkPassport's mock passport.
 */
export class LocalSource implements CircuitSource {
  constructor(private readonly dir: string) {}

  async manifest(version: string): Promise<CircuitManifest> {
    const manifest = readJson(path.join(this.dir, "manifest.json")) as CircuitManifest
    if (manifest.version !== version) {
      throw new Error(`Local circuits are version ${manifest.version}, not ${version}`)
    }
    return manifest
  }

  async packaged(name: string): Promise<PackagedCircuit> {
    if (!/^[a-z0-9_]+$/.test(name)) throw new Error(`Bad circuit name ${name}`)
    return { name, ...readJson(path.join(this.dir, `${name}.json`)) } as PackagedCircuit
  }
}

export function circuitSource(spec: string, registryChainId: number): CircuitSource {
  return spec === "registry" ? new RegistrySource(registryChainId) : new LocalSource(spec)
}

function cached<T>(map: Map<string, Promise<T>>, key: string, load: () => Promise<T>): Promise<T> {
  const hit = map.get(key)
  if (hit) return hit
  const loading = load()
  map.set(key, loading)
  loading.catch(() => map.delete(key))
  return loading
}

function readJson(file: string): Record<string, unknown> {
  return JSON.parse(fs.readFileSync(file, "utf8"))
}
