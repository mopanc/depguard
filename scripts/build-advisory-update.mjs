#!/usr/bin/env node
/**
 * Builds the signed advisory update that installed copies of depguard fetch
 * (see src/advisory-update.ts). Run by the daily scan after the precision gate:
 *
 *   node scripts/build-advisory-update.mjs --out <dir>
 *
 * For each recent release tag it writes delta-<base>.json: every package that
 * was added or changed since the database in that release (current value,
 * compact form) and every package that was removed. index.json pins each
 * delta by SHA-256 and carries the current exception list; index.json.sig is
 * its Ed25519 signature, made with the PEM private key in ADVISORY_SIGNING_KEY.
 *
 * --unsigned skips the signature (local inspection only; clients reject it).
 * Needs the full git history and tags (actions/checkout fetch-depth: 0).
 */
import { execFileSync } from 'node:child_process'
import { createHash, createPrivateKey, createPublicKey, sign } from 'node:crypto'
import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { compactAdvisoryDb } from './pack-advisory-db.mjs'
import { assertNotShrunk, MAX_LOST } from './check-db-shrink.mjs'

/** Releases from the last ~6 months get a delta; older installs use the oldest one. */
const MAX_AGE_DAYS = 183
const MAX_BASES = 12
const DB_PATH = 'src/data/advisory-db.json'

/**
 * Packages that differ from any of `bases` (current value) and packages that
 * any of them has but `current` does not. Several releases can ship different
 * data under the same database version, so one delta must cover all of them.
 */
export function computeDelta(bases, current) {
  const changed = {}
  const removed = new Set()
  for (const base of bases) {
    for (const [name, pkg] of Object.entries(current)) {
      if (!(name in changed) && JSON.stringify(base[name]) !== JSON.stringify(pkg)) changed[name] = pkg
    }
    for (const name of Object.keys(base)) if (!(name in current)) removed.add(name)
  }
  return { packages: compactAdvisoryDb({ packages: changed }).packages, removed: [...removed].sort() }
}

function git(args, root) {
  return execFileSync('git', args, { cwd: root, encoding: 'utf8', maxBuffer: 512 * 1024 * 1024 })
}

/** Database version → the package maps of every recent release that shipped it. */
function releaseBases(root, now) {
  const lines = git(['tag', '-l', 'v*', '--sort=-creatordate', '--format=%(refname:short) %(creatordate:unix)'], root).trim().split('\n').filter(Boolean)
  const cutoff = now / 1000 - MAX_AGE_DAYS * 86400
  const bases = new Map()
  let tags = 0
  for (const line of lines) {
    const [tag, created] = line.split(' ')
    if (Number(created) < cutoff || tags >= MAX_BASES) break
    let data
    try {
      data = JSON.parse(git(['show', `${tag}:${DB_PATH}`], root))
    } catch {
      continue
    }
    if (!/^\d{4}-\d{2}-\d{2}$/.test(data.version ?? '')) continue
    tags++
    bases.set(data.version, [...(bases.get(data.version) ?? []), data.packages])
  }
  return bases
}

export function buildUpdate({ root, outDir, signingKeyPem, now = Date.now() }) {
  const current = JSON.parse(readFileSync(join(root, DB_PATH), 'utf8'))
  const exceptions = JSON.parse(readFileSync(join(root, 'src', 'data', 'advisory-db-exceptions.json'), 'utf8'))
  const bases = releaseBases(root, now)
  // The daily check compares with the day before. This one catches entries lost any other
  // way, such as a merged pull request, against the newest release people have installed.
  const newest = [...bases].filter(([base]) => base <= current.version).sort((a, b) => a[0].localeCompare(b[0])).at(-1)
  if (newest) {
    const before = newest[1][0]
    assertNotShrunk(before, current.packages, { limit: Math.max(MAX_LOST, Math.floor(Object.keys(before).length / 100)) })
  }
  rmSync(outDir, { recursive: true, force: true })
  mkdirSync(outDir, { recursive: true })

  const deltas = []
  for (const [base, packages] of bases) {
    if (base > current.version) continue
    const delta = computeDelta(packages, current.packages)
    const file = `delta-${base}.json`
    const body = Buffer.from(JSON.stringify({ format: 1, base, version: current.version, ...delta }))
    writeFileSync(join(outDir, file), body)
    deltas.push({
      base,
      file,
      sha256: createHash('sha256').update(body).digest('hex'),
      bytes: body.length,
      packages: Object.keys(delta.packages).length + delta.removed.length,
    })
  }
  deltas.sort((a, b) => a.base.localeCompare(b.base))
  // No release found means a shallow or tagless checkout, not "nothing changed": an index
  // without deltas would tell every install it is current. Fail instead of publishing it.
  if (!deltas.length) throw new Error('no release tag with an advisory database found: is the checkout shallow or missing tags (fetch-depth: 0)?')

  const index = Buffer.from(JSON.stringify({
    format: 1,
    version: current.version,
    generatedAt: new Date(now).toISOString(),
    exceptions,
    deltas,
  }, null, 2) + '\n')
  writeFileSync(join(outDir, 'index.json'), index)

  let publicKey = null
  if (signingKeyPem) {
    const key = createPrivateKey(signingKeyPem)
    if (key.asymmetricKeyType !== 'ed25519') throw new Error('ADVISORY_SIGNING_KEY is not an Ed25519 key')
    writeFileSync(join(outDir, 'index.json.sig'), sign(null, index, key).toString('base64') + '\n')
    publicKey = createPublicKey(key).export({ type: 'spki', format: 'pem' })
  }
  return { version: current.version, deltas, publicKey }
}

const isMain = process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]
if (isMain) {
  const args = process.argv.slice(2)
  const outIdx = args.indexOf('--out')
  if (outIdx < 0 || !args[outIdx + 1]) {
    console.error('usage: build-advisory-update.mjs --out <dir> [--unsigned]')
    process.exit(2)
  }
  const unsigned = args.includes('--unsigned')
  const signingKeyPem = process.env.ADVISORY_SIGNING_KEY
  if (!signingKeyPem && !unsigned) {
    console.error('ADVISORY_SIGNING_KEY is not set (use --unsigned for a local, unusable build)')
    process.exit(1)
  }
  const root = join(dirname(fileURLToPath(import.meta.url)), '..')
  const r = buildUpdate({ root, outDir: args[outIdx + 1], signingKeyPem: unsigned ? null : signingKeyPem })
  console.log(`advisory update ${r.version}${unsigned ? ' (UNSIGNED)' : ''}`)
  for (const d of r.deltas) console.log(`  base ${d.base}: ${d.packages} packages, ${(d.bytes / 1024).toFixed(1)} KB`)
}
