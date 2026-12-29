#!/usr/bin/env node
/**
 * Stops the daily job when the malware database loses entries it had before.
 * A lost entry turns known malware into "clean" on every installed copy, because
 * the signed update also carries removals.
 *
 *   node scripts/check-db-shrink.mjs     compare src/data/advisory-db.json with the last commit
 *
 * MAX_LOST: in the 45 updates up to 2026-12-29 no package was ever lost. A few can be
 * right (an advisory withdrawn), so up to 20 pass. For more, a person looks first and
 * runs the workflow by hand with allow_shrink.
 */
import { execFileSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'

export const MAX_LOST = 20
const DB_PATH = 'src/data/advisory-db.json'

/** Packages of `before` that are gone, have fewer incidents, or have an incident left without versions. */
export function lostEntries(before, after) {
  const usable = pkg => (pkg?.incidents ?? []).filter(i => i.version).length
  return Object.keys(before).filter(name => !Object.hasOwn(after, name) || usable(after[name]) < usable(before[name]))
}

export function assertNotShrunk(before, after, { limit = MAX_LOST, allow = process.env.ALLOW_DB_SHRINK === 'true' } = {}) {
  const lost = lostEntries(before, after)
  if (lost.length > limit && !allow) {
    throw new Error(`the malware database lost ${lost.length} entries (limit ${limit}): ${lost.slice(0, 10).join(', ')}${lost.length > 10 ? ', ...' : ''}. Nothing was published. If this is right, run the workflow by hand with allow_shrink.`)
  }
  return lost
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const before = JSON.parse(execFileSync('git', ['show', `HEAD:${DB_PATH}`], { encoding: 'utf8', maxBuffer: 512 * 1024 * 1024 }))
  const after = JSON.parse(readFileSync(DB_PATH, 'utf8'))
  try {
    const lost = assertNotShrunk(before.packages, after.packages)
    console.log(`malware database: ${Object.keys(before.packages).length} -> ${Object.keys(after.packages).length} packages, ${lost.length} lost${lost.length ? `: ${lost.slice(0, 20).join(', ')}` : ''}`)
  } catch (e) {
    console.error(`::error::${e.message}`)
    process.exit(1)
  }
}
