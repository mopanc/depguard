/**
 * Known compromised packages database.
 *
 * Curated list of npm packages with documented security incidents:
 * supply chain attacks, account hijacks, maintainer sabotage, typosquats, protestware.
 *
 * Data stored in src/data/advisory-db.json, loaded once into Map on first access.
 * Lookups are O(1) via Map.get().
 *
 * Ships with each depguard release. Entry points (CLI, MCP server, Claude Code
 * hook) call initAdvisoryUpdates(), which layers the signed daily update from
 * advisory-update.ts on top; library use stays offline unless it opts in.
 * Zero dependencies — only Node.js built-ins.
 */

import { existsSync, readFileSync } from 'node:fs'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { createRequire } from 'node:module'
import { AdvisoryTable } from './advisory-table.js'
import { matchesCompromisedRange } from './semver.js'
import { readVerifiedUpdate, refreshAdvisoryUpdate, CHECK_INTERVAL_MS, type RefreshResult, type UpdateOptions } from './advisory-update.js'

export type IncidentOrigin = 'curated' | 'ghsa' | 'osv'

export interface Incident {
  version: string
  type: 'supply-chain' | 'account-hijack' | 'maintainer-sabotage' | 'typosquat' | 'protestware'
  date: string
  cve: string | null
  description: string
  origin?: IncidentOrigin  // undefined treated as 'curated' for legacy entries
}

/** Entry in the exception list — package+identifier pair we explicitly trust. */
export interface AdvisoryException {
  package: string
  /** Either a GHSA id, CVE id, or "*" to suppress every incident for the package. */
  id: string
  reason: string
  /**
   * Official advisories (GHSA ids) that wrongly call this package itself
   * malicious. They are left out of audit results for the package, not only
   * out of compromise checks.
   */
  disputedAdvisories?: string[]
}

export interface CompromisedPackage {
  compromised: boolean
  severity: 'critical' | 'high' | 'low'
  incidents: Incident[]
}

interface AdvisoryDBData {
  version: string
  packages: Record<string, CompromisedPackage>
}

/**
 * The npm package ships a compacted copy of the database (scripts/pack-advisory-db.mjs)
 * that omits fields with a default value. Restore them so every consumer sees
 * the full shape. A missing `origin` is left missing on purpose: it means curated.
 */
export function expandCompromisedPackage(name: string, raw: Partial<CompromisedPackage> & { incidents?: Array<Partial<Incident>> }): CompromisedPackage {
  return {
    compromised: raw.compromised ?? true,
    severity: raw.severity ?? 'critical',
    incidents: (raw.incidents ?? []).map(i => ({
      // A missing range must never mean "all versions" (FP policy): match nothing
      version: i.version ?? '<0.0.0',
      type: i.type ?? 'supply-chain',
      date: i.date ?? '',
      cve: i.cve ?? null,
      description: i.description ?? `Malware in ${name}`,
      ...(i.origin !== undefined ? { origin: i.origin } : {}),
    })),
  }
}

/** The list in the package, with the verified daily update on top. */
interface Database {
  base: AdvisoryTable
  update: AdvisoryTable
  removed: ReadonlySet<string>
  size: number
}
const EMPTY = AdvisoryTable.from({})
const only = (base: AdvisoryTable): Database => ({ base, update: EMPTY, removed: new Set(), size: base.size })

let db: Database | null = null

/** Entries are read from the table on each lookup, and not kept: see advisory-table.ts. */
function find(name: string): CompromisedPackage | undefined {
  if (!db) return undefined
  const raw = db.update.get(name) ?? (db.removed.has(name) ? undefined : db.base.get(name))
  return raw === undefined ? undefined : expandCompromisedPackage(name, raw as Partial<CompromisedPackage>)
}
let dbVersion = ''
/** Version of the database that shipped in the package, before any update. */
let bundledVersion = ''
let updatesEnabled = false
let updateOptions: UpdateOptions = {}
/** name → set of suppressed ids ("*" suppresses every incident) */
let exceptions: Map<string, Set<string>> = new Map()
/** name → disputed official advisory id (upper case GHSA) → reason */
let disputed: Map<string, Map<string, string>> = new Map()

/**
 * Load the advisory database from the bundled JSON file.
 * Called automatically on first lookup. Subsequent calls are no-ops.
 */
function ensureLoaded(): void {
  if (db) return

  db = only(EMPTY)
  exceptions = new Map()
  disputed = new Map()
  try {
    const thisDir = dirname(fileURLToPath(import.meta.url))
    const possibleDirs = [
      join(thisDir, 'data'),                          // dist/data/
      join(thisDir, '..', 'src', 'data'),             // src/data/ from dist/
      join(process.cwd(), 'src', 'data'),
      join(process.cwd(), 'dist', 'data'),
    ]

    for (const dataDir of possibleDirs) {
      try {
        const { table, version } = readTable(dataDir)
        dbVersion = bundledVersion = version
        db = only(table)

        try {
          const excRaw = readFileSync(join(dataDir, 'advisory-db-exceptions.json'), 'utf-8')
          loadExceptions(JSON.parse(excRaw))
        } catch { /* exceptions file optional */ }
        applyUpdate()
        return
      } catch { /* try next path */ }
    }

    // Final fallback: use createRequire which esbuild can statically resolve.
    try {
      const esmRequire = createRequire(import.meta.url)
      const data: AdvisoryDBData = esmRequire('../src/data/advisory-db.json')
      dbVersion = bundledVersion = data.version ?? 'unknown'
      db = only(AdvisoryTable.from(data.packages))
      try {
        const exc = esmRequire('../src/data/advisory-db-exceptions.json')
        loadExceptions(exc)
      } catch { /* optional */ }
      applyUpdate()
    } catch { /* no database: isDatabaseLoaded says so */ }
  } catch { /* no database: isDatabaseLoaded says so */ }
}

/** Lists already open: a reload, after an update, must not open the same file again. */
const opened = new Map<string, { table: AdvisoryTable; version: string }>()

/** The packed list of the npm package, which stays in its file, or the readable one of the repository. */
function readTable(dir: string): { table: AdvisoryTable; version: string } {
  const packed = join(dir, 'advisory-db.packed')
  const known = opened.get(packed)
  if (known) return known
  if (!existsSync(packed)) {
    const data: AdvisoryDBData = JSON.parse(readFileSync(join(dir, 'advisory-db.json'), 'utf-8'))
    return { table: AdvisoryTable.from(data.packages), version: data.version ?? 'unknown' }
  }
  const list = AdvisoryTable.open(packed)
  opened.set(packed, list)
  return list
}

/** Layer the cached, verified update over the bundled data. Any problem leaves the bundled data as it is. */
function applyUpdate(): void {
  if (!updatesEnabled || !db) return
  const update = readVerifiedUpdate(bundledVersion, updateOptions)
  if (!update) return
  try {
    if (update.delta) {
      const { base } = db, table = AdvisoryTable.from(update.delta.packages), removed = new Set(update.delta.removed)
      let size = base.size
      for (const name of removed) if (base.has(name)) size--
      for (const name of table.names()) if (removed.has(name) || !base.has(name)) size++
      db = { base, update: table, removed, size }
    }
    const exc = update.index.exceptions as { exceptions?: unknown } | undefined
    if (Array.isArray(exc?.exceptions)) {
      exceptions = new Map()
      disputed = new Map()
      loadExceptions(exc)
    }
    // Only data actually applied may move the version: an index without a delta for this
    // install changes nothing, and must not make the database look current.
    if (update.delta) dbVersion = update.index.version
  } catch { /* keep what loaded */ }
}

let lastRefresh = 0
let inflight: Promise<RefreshResult> | null = null

/**
 * Use signed advisory updates from now on, and check for a newer one when the
 * last check is old. Waits at most `waitMs` for the check; a slower one keeps
 * going and the next lookup sees its result. Never throws, never blocks longer
 * than `waitMs`.
 */
export async function initAdvisoryUpdates(options: UpdateOptions & { waitMs?: number } = {}): Promise<RefreshResult | 'pending'> {
  const { waitMs = 0, ...rest } = options
  if (!updatesEnabled || Object.keys(rest).length) {
    updatesEnabled = true
    updateOptions = rest
    db = null
  }
  if (!inflight && Date.now() - lastRefresh >= CHECK_INTERVAL_MS) {
    lastRefresh = Date.now()
    ensureLoaded()
    // A one-shot caller that waits gives up the download at the same moment, so it can exit on time.
    inflight = refreshAdvisoryUpdate(bundledVersion, waitMs > 0 ? { timeoutMs: waitMs, ...updateOptions } : updateOptions)
      .then(result => {
        if (result === 'updated') db = null
        return result
      })
      .catch((): RefreshResult => 'failed')
      .finally(() => { inflight = null })
  }
  if (!inflight) return 'fresh'
  if (waitMs <= 0) return 'pending'
  const timeout = new Promise<'pending'>(resolve => setTimeout(() => resolve('pending'), waitMs).unref())
  return Promise.race([inflight, timeout])
}

/** What to say when the malware list itself could not be loaded: every lookup would come back empty. */
export const DATABASE_MISSING = 'depguard\'s list of known malware could not be loaded, so nothing was compared with it. Reinstall depguard'

/** False when the malware list could not be loaded. An empty list matches nothing, which must never read as clean. */
export function isDatabaseLoaded(): boolean {
  ensureLoaded()
  return (db?.size ?? 0) > 0
}

/** Behave as if no database file could be read, until resetAdvisoryUpdates (tests). */
export function dropDatabaseForTests(): void {
  db = only(EMPTY)
}

/** Back to the bundled database only (tests). */
export function resetAdvisoryUpdates(): void {
  updatesEnabled = false
  updateOptions = {}
  lastRefresh = 0
  inflight = null
  db = null
}

/** Bundled database version, and the version in use after any update. */
export function getDBVersions(): { bundled: string; current: string } {
  ensureLoaded()
  return { bundled: bundledVersion, current: dbVersion }
}

function loadExceptions(parsed: unknown): void {
  if (!parsed || typeof parsed !== 'object') return
  const list = (parsed as { exceptions?: AdvisoryException[] }).exceptions
  if (!Array.isArray(list)) return
  for (const e of list) {
    if (!e?.package || !e?.id) continue
    const set = exceptions.get(e.package) ?? new Set<string>()
    set.add(e.id)
    exceptions.set(e.package, set)
    for (const id of e.disputedAdvisories ?? []) {
      const ids = disputed.get(e.package) ?? new Map<string, string>()
      ids.set(id.toUpperCase(), e.reason)
      disputed.set(e.package, ids)
    }
  }
}

/**
 * Returns the documented reason when an official advisory (identified by its
 * URL, which carries the GHSA id) wrongly calls `name@version` malicious, else
 * null. Audits drop these advisories so a clean package is not reported as
 * malware. A version the database itself lists as compromised (opencv.js
 * 1.0.1) is never treated as disputed.
 */
export function disputedAdvisoryReason(name: string, version: string, advisoryUrl: string): string | null {
  ensureLoaded()
  const ids = disputed.get(name)
  if (!ids) return null
  if (getCompromisedIncidents(name, version).length > 0) return null
  const ghsa = advisoryUrl.match(/GHSA(-[23456789cfghjmpqrvwx]{4}){3}/i)?.[0]?.toUpperCase()
  return ghsa ? ids.get(ghsa) ?? null : null
}

function isExcepted(name: string, incident: Incident): boolean {
  const set = exceptions.get(name)
  if (!set) return false
  if (set.has('*')) return true
  if (incident.cve && set.has(incident.cve)) return true
  return false
}

/**
 * Look up package-level incident history. Returns null if package is not in DB,
 * or if every incident for the package is excepted (no signal to act on).
 *
 * NOTE: this is name-based only — does NOT verify the user's installed version
 * matches an affected range. For scoring/guard/blocking decisions, use
 * `getCompromisedIncidents(name, version)` instead. See policy
 * `depguard-false-positive-aversion-policy`.
 */
export function lookupCompromised(name: string): CompromisedPackage | null {
  ensureLoaded()
  const pkg = find(name)
  if (!pkg) return null
  const remaining = pkg.incidents.filter(i => !isExcepted(name, i))
  if (remaining.length === 0) return null
  if (remaining.length === pkg.incidents.length) return pkg
  return { ...pkg, incidents: remaining }
}

/**
 * Version-aware compromise check. Returns the list of incidents whose
 * `version` range INCLUDES the supplied version, after applying the exception
 * list. Empty array = package+version is not compromised.
 *
 * This is the FP-averse path. Use it from scorer, guard, daily-scan — anywhere
 * a decision (block / score=0 / alert) is made about a specific installed version.
 */
/**
 * npm replaces a removed malicious package with an empty "security holding"
 * release (0.0.1-security, 0.0.1-security.1, ...). Installing it means the
 * malware was already gone, so it must never be reported as compromised.
 */
const SECURITY_PLACEHOLDER = /^\d+\.\d+\.\d+-security(?:\.\d+)?$/

export function isSecurityPlaceholder(version: string): boolean {
  return SECURITY_PLACEHOLDER.test(version)
}

export function getCompromisedIncidents(name: string, version: string): Incident[] {
  ensureLoaded()
  const pkg = find(name)
  if (!pkg || !version) return []
  if (SECURITY_PLACEHOLDER.test(version)) return []
  return pkg.incidents.filter(i => {
    if (isExcepted(name, i)) return false
    return matchesCompromisedRange(version, i.version)
  })
}

/**
 * Check if a specific version of a package is known to be compromised.
 * Thin boolean wrapper over getCompromisedIncidents.
 */
export function isVersionCompromised(name: string, version: string): boolean {
  return getCompromisedIncidents(name, version).length > 0
}

/**
 * Get all incidents for a package (name-based, no version filter).
 * Excepted incidents are filtered out.
 */
export function getIncidents(name: string): Incident[] {
  ensureLoaded()
  const pkg = find(name)
  if (!pkg) return []
  return pkg.incidents.filter(i => !isExcepted(name, i))
}

/**
 * Get the database version string.
 */
export function getDBVersion(): string {
  ensureLoaded()
  return dbVersion
}

/**
 * Get total number of packages in the database.
 */
export function getDBSize(): number {
  ensureLoaded()
  return db?.size ?? 0
}
