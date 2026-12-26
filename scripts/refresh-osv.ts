#!/usr/bin/env node --import tsx
/**
 * Adds to advisory-db.json the malicious npm versions that OSV lists and
 * GitHub does not. Rules in osv-import.ts. Runs after refresh-advisory-db.ts,
 * so versions GitHub already covers are skipped.
 *
 *   npx tsx scripts/refresh-osv.ts                    records changed since the last refresh
 *   npx tsx scripts/refresh-osv.ts --records <file>   records from a JSON Lines file (first import)
 *
 * Records with a version npm still serves are kept by id in
 * .github/state/osv-waiting.json and looked at again on every run.
 */
import { readFileSync, writeFileSync } from 'node:fs'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { applyRecord, removeRecord, uncovered } from './osv-import.js'
import type { Database, OsvRecord } from './osv-import.js'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const DB_PATH = process.env.DEPGUARD_ADVISORY_DB_PATH ?? join(root, 'src', 'data', 'advisory-db.json')
const WAITING_PATH = process.env.DEPGUARD_OSV_WAITING_PATH ?? join(root, '.github', 'state', 'osv-waiting.json')
const OSV = 'https://osv-vulnerabilities.storage.googleapis.com/npm'
const PARALLEL = 16
const DAY = 86_400_000

/** Null on 404. Throws after three failed attempts. */
async function get(url: string, headers: Record<string, string> = {}): Promise<Response | null> {
  for (let attempt = 1; ; attempt++) {
    try {
      const res = await fetch(url, { headers, signal: AbortSignal.timeout(30_000) })
      if (res.status === 404) return null
      if (res.ok) return res
      throw new Error(`HTTP ${res.status}`)
    } catch (e) {
      if (attempt === 3) throw new Error(`${url}: ${(e as Error).message}`)
      await new Promise(r => setTimeout(r, attempt * 2000))
    }
  }
}

async function forEach<T>(items: T[], work: (item: T) => Promise<void>): Promise<void> {
  let next = 0
  await Promise.all(Array.from({ length: PARALLEL }, async () => { while (next < items.length) await work(items[next++]) }))
}

async function publishedVersions(name: string): Promise<Set<string>> {
  const res = await get(`https://registry.npmjs.org/${name.replace('/', '%2f')}`, { accept: 'application/vnd.npm.install-v1+json' })
  if (!res) return new Set()
  const body = await res.json() as { versions?: Record<string, unknown> }
  return new Set(Object.keys(body.versions ?? {}))
}

/** Ids changed on or after `since`. The list is sorted, newest first. */
async function changedIds(since: number): Promise<string[]> {
  const res = await get(`${OSV}/modified_id.csv`)
  if (!res) throw new Error('OSV change list not found')
  const ids: string[] = []
  for (const line of (await res.text()).split('\n')) {
    const [modified, id] = line.trim().split(',')
    if (!id) continue
    if (Date.parse(modified) < since) break
    if (id.startsWith('MAL-')) ids.push(id)
  }
  return ids
}

async function refresh(): Promise<void> {
  const startedAt = new Date()
  const db = JSON.parse(readFileSync(DB_PATH, 'utf8')) as Database & { version: string; lastRefreshBySource?: Record<string, string> }
  let waitingIds: string[] = []
  try { waitingIds = (JSON.parse(readFileSync(WAITING_PATH, 'utf8')) as { ids: string[] }).ids } catch { /* first run */ }

  const file = process.argv.includes('--records') ? process.argv[process.argv.indexOf('--records') + 1] : null
  const records: OsvRecord[] = []
  const failed: string[] = []
  let refreshedTo = startedAt.toISOString()
  if (file) {
    for (const line of readFileSync(file, 'utf8').split('\n')) if (line) records.push(JSON.parse(line) as OsvRecord)
    // The file is a snapshot: the next run reads everything changed after it.
    refreshedTo = records.reduce((max, r) => r.modified > max ? r.modified : max, '')
  } else {
    const last = db.lastRefreshBySource?.osv
    if (!last) throw new Error('no OSV data yet: run the first import with --records')
    // One day of overlap: the export is written some time after a record changes.
    const ids = [...new Set([...await changedIds(Date.parse(last) - DAY), ...waitingIds])]
    console.log(`[refresh-osv] ${ids.length} records to read`)
    await forEach(ids, async id => {
      try {
        const res = await get(`${OSV}/${id}.json`)
        if (res) records.push(await res.json() as OsvRecord)
      } catch { failed.push(id) }
    })
  }

  const names = new Set(records.flatMap(r => uncovered(db, r).map(x => x.name)))
  const published = new Map<string, Set<string>>()
  await forEach([...names], async name => {
    try { published.set(name, await publishedVersions(name)) } catch { /* its records wait for the next run */ }
  })

  // Packages by the OSV record that added them, so a changed record is replaced.
  const holders = new Map<string, string[]>()
  for (const [name, pkg] of Object.entries(db.packages)) {
    for (const i of pkg.incidents) if (i.origin === 'osv' && i.cve) holders.set(i.cve, [...holders.get(i.cve) ?? [], name])
  }

  const added: string[] = [], waiting: string[] = [], nextWaiting = new Set(failed)
  records.sort((a, b) => a.id < b.id ? -1 : 1)
  for (const record of records) {
    if (uncovered(db, record).some(x => !published.has(x.name))) { nextWaiting.add(record.id); continue }
    removeRecord(db, record.id, holders.get(record.id) ?? [])
    const result = applyRecord(db, record, published)
    added.push(...result.added)
    waiting.push(...result.waiting)
    if (result.waiting.length) nextWaiting.add(record.id)
  }

  const sorted: Database['packages'] = {}
  for (const k of Object.keys(db.packages).sort()) sorted[k] = db.packages[k]
  db.packages = sorted
  db.version = startedAt.toISOString().split('T')[0]
  db.lastRefreshBySource = { ...db.lastRefreshBySource, osv: refreshedTo }
  writeFileSync(DB_PATH, JSON.stringify(db, null, 2) + '\n')
  writeFileSync(WAITING_PATH, JSON.stringify({ ids: [...nextWaiting].sort() }, null, 2) + '\n')

  console.log(`[refresh-osv] records: ${records.length}, versions from OSV: ${added.length}, still on npm and waiting: ${waiting.length}, unreadable now: ${failed.length}`)
  for (const v of added.slice(0, 10)) console.log(`    + ${v}`)
  for (const v of waiting.slice(0, 10)) console.log(`    waiting: ${v}`)
}

refresh().catch(e => {
  console.error('refresh-osv failed:', e)
  process.exit(1)
})
