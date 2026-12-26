/**
 * Pure conversion of OSV malicious-package records (OpenSSF, ids MAL-...) into
 * advisory-db incidents. Kept separate from refresh-osv.ts so the
 * false-positive rules are unit-tested.
 *
 * GitHub's database does not list every hijack: posthog-js@1.297.3 (November
 * 2025) is only in OSV, and GitHub withdrew its advisory for nx. Three rules
 * keep this source precise:
 *   - only records that name exact versions. Records for a whole package are
 *     left out: most are token-farming spam, or are already in GitHub's data.
 *   - only versions that npm no longer serves. A listed version that can still
 *     be installed waits, and is looked at again on every refresh.
 *   - never a withdrawn record. One withdrawn later is removed again.
 */
import type { Incident } from './ghsa-import.js'
import { matchesCompromisedRange } from '../src/semver.js'

export interface OsvRecord {
  id: string
  published: string
  modified: string
  withdrawn?: string | null
  affected?: Array<{
    package?: { ecosystem: string; name: string }
    versions?: string[] | null
    ranges?: Array<{ events?: Array<Record<string, string>> | null }> | null
  }> | null
}

export interface Database {
  packages: Record<string, { compromised: boolean; severity: 'critical' | 'high' | 'low'; incidents: Incident[] }>
}

/** The npm packages and exact versions a record names. Empty when it is withdrawn or covers whole packages. */
export function exactVersions(record: OsvRecord): Array<{ name: string; versions: string[] }> {
  if (record.withdrawn || !record.id.startsWith('MAL-')) return []
  const found = new Map<string, Set<string>>()
  for (const a of record.affected ?? []) {
    if (a.package?.ecosystem !== 'npm' || !a.package.name || !a.versions?.length) continue
    // Any range makes the exact list incomplete or wider than it looks.
    if ((a.ranges ?? []).some(r => r.events?.length)) continue
    const set = found.get(a.package.name) ?? new Set<string>()
    for (const v of a.versions) if (/^\d+\.\d+\.\d+/.test(v)) set.add(v)
    if (set.size) found.set(a.package.name, set)
  }
  return [...found].map(([name, versions]) => ({ name, versions: [...versions] }))
}

/** What a record names and no other source or record covers yet. */
export function uncovered(db: Database, record: OsvRecord): Array<{ name: string; versions: string[] }> {
  return exactVersions(record).map(({ name, versions }) => {
    const others = (db.packages[name]?.incidents ?? []).filter(i => !(i.origin === 'osv' && i.cve === record.id))
    return { name, versions: versions.filter(v => !others.some(i => matchesCompromisedRange(v, i.version))) }
  }).filter(x => x.versions.length > 0)
}

/** Takes out what an earlier version of this record added. */
export function removeRecord(db: Database, id: string, names?: Iterable<string>): void {
  for (const name of names ?? Object.keys(db.packages)) {
    const pkg = db.packages[name]
    if (!pkg?.incidents.some(i => i.origin === 'osv' && i.cve === id)) continue
    pkg.incidents = pkg.incidents.filter(i => !(i.origin === 'osv' && i.cve === id))
    if (!pkg.incidents.length) delete db.packages[name]
  }
}

/**
 * Applies one record. `published` holds the versions npm serves now, for each
 * package the record names. Returns the versions added, and those that wait
 * because npm still serves them.
 */
export function applyRecord(db: Database, record: OsvRecord, published: Map<string, Set<string>>): { added: string[]; waiting: string[] } {
  const added: string[] = [], waiting: string[] = []
  for (const { name, versions } of uncovered(db, record)) {
    const live = published.get(name)
    if (!live) throw new Error(`no registry answer for ${name}`)
    const gone: string[] = []
    for (const v of versions) {
      if (live.has(v)) waiting.push(`${name}@${v}`)
      else gone.push(v)
    }
    if (!gone.length) continue
    const incident: Incident = {
      version: gone.map(v => `= ${v}`).join(' || '),
      type: 'supply-chain',
      date: record.published.split('T')[0],
      cve: record.id,
      description: `Malware in ${name}`,
      origin: 'osv',
    }
    const pkg = db.packages[name]
    if (pkg) { pkg.incidents.push(incident); pkg.severity = 'critical' }
    else db.packages[name] = { compromised: true, severity: 'critical', incidents: [incident] }
    added.push(...gone.map(v => `${name}@${v}`))
  }
  return { added, waiting }
}
