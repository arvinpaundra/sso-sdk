/**
 * Copies the SSO's API contract (`contract/src/*.ts` and `contract/openapi.json`) into `src/contract/`
 * from a pinned tag or commit of the public GitHub repository, and records the pin in
 * `contract.lock.json`.
 *
 *   bun scripts/sync-contract.ts               # re-sync the ref already in the lock
 *   bun scripts/sync-contract.ts --ref v1.2.0  # move the pin to a tag (or a commit SHA)
 *
 * A branch is refused: the same pin must always give the same SDK.
 */
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { parseArgs } from "node:util"
import { contentHash, contractDir, header, type Lock, lockPath, readLock, syncedFiles } from "./contract.ts"

const { values } = parseArgs({ options: { ref: { type: "string" } } })

const previous = readLock()
const repo = previous.repo
const ref = values.ref ?? previous.ref

const isCommit = /^[0-9a-f]{7,40}$/.test(ref)
if (!isCommit) {
  const tags = Bun.spawnSync(["git", "ls-remote", "--tags", `https://github.com/${repo}.git`, ref])
  if (tags.exitCode !== 0 || tags.stdout.toString().trim() === "") {
    console.error(`sync-contract: ${ref} is neither a commit SHA nor a tag of ${repo}`)
    process.exit(1)
  }
}

const response = await fetch(`https://codeload.github.com/${repo}/tar.gz/${ref}`)
if (!response.ok) {
  console.error(`sync-contract: GitHub answered ${response.status} for ${repo}@${ref}`)
  process.exit(1)
}

const workDir = mkdtempSync(join(tmpdir(), "sso-contract-"))

try {
  const archive = join(workDir, "repo.tar.gz")
  await Bun.write(archive, response)

  // GitHub prefixes every entry with `<name>-<ref>/`.
  const extract = Bun.spawnSync(["tar", "-xzf", archive, "-C", workDir, "--strip-components=1"])
  if (extract.exitCode !== 0) {
    console.error(`sync-contract: could not extract the contract: ${extract.stderr.toString()}`)
    process.exit(1)
  }

  for (const name of syncedFiles()) {
    rmSync(join(contractDir, name))
  }

  const sourceDir = join(workDir, "contract", "src")
  const banner = header({ repo, ref })

  for (const name of readdirSync(sourceDir).filter((file) => file.endsWith(".ts"))) {
    writeFileSync(join(contractDir, name), banner + readFileSync(join(sourceDir, name), "utf8"))
  }

  writeFileSync(join(contractDir, "openapi.json"), readFileSync(join(workDir, "contract", "openapi.json")))

  const lock: Lock = { repo, ref, contentHash: contentHash() }
  writeFileSync(lockPath, `${JSON.stringify(lock, null, 2)}\n`)

  console.log(`sync-contract: src/contract/ now follows ${repo}@${ref} (${syncedFiles().length} files)`)
} finally {
  rmSync(workDir, { recursive: true, force: true })
}
