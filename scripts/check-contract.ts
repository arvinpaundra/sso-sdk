/**
 * Fails when `src/contract/` is no longer exactly what `contract.lock.json` pins:
 *  1. a synced file was edited by hand (its fingerprint changed), or
 *  2. the contract, compiled with this SDK's Effect, no longer produces the pinned `openapi.json`
 *     (the API the SDK would call differs from the one the server checks itself against).
 */
import { readFileSync } from "node:fs"
import { join } from "node:path"
import { isDeepStrictEqual } from "node:util"
import { OpenApi } from "effect/http-api"
import { SsoApi } from "../src/contract/api.ts"
import { contentHash, contractDir, readLock } from "./contract.ts"

const lock = readLock()
let failed = false

if (contentHash() !== lock.contentHash) {
  console.error("check-contract: src/contract/ differs from contract.lock.json; run `bun run contract:sync`")
  failed = true
}

const pinned = JSON.parse(readFileSync(join(contractDir, "openapi.json"), "utf8"))
const generated = JSON.parse(JSON.stringify(OpenApi.fromApi(SsoApi)))

if (!isDeepStrictEqual(generated, pinned)) {
  console.error(`check-contract: the contract no longer produces the openapi.json of ${lock.repo}@${lock.ref}`)
  failed = true
}

if (failed) {
  process.exit(1)
}

console.log(`check-contract: src/contract/ matches ${lock.repo}@${lock.ref}`)
