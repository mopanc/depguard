/**
 * Signed updates for the advisory database.
 *
 * The npm package ships the database as it was on release day. A pinned
 * install would otherwise never learn about an advisory published after that.
 * The daily scan publishes, on the `advisory-update` branch:
 *
 *   index.json        what changed since each recent release, plus the
 *                     current exception list
 *   index.json.sig    Ed25519 signature of index.json (base64)
 *   delta-<base>.json the packages added, changed or removed since the
 *                     database dated <base>; index.json holds its SHA-256
 *
 * Only index.json is signed: it pins every delta by hash. The public keys are
 * compiled in below, so a compromised mirror, CDN or branch cannot inject an
 * advisory or an exception without the private key, which lives only in the
 * GitHub Actions secret ADVISORY_SIGNING_KEY.
 *
 * Fail open: no network, a bad signature, a wrong hash or a corrupt cache all
 * mean "use the database that shipped in the package". Nothing here throws.
 * Opt out with DEPGUARD_OFFLINE=1 (or DEPGUARD_NO_UPDATE=1).
 *
 * Zero dependencies: node:crypto, node:fs and global fetch only.
 */

import { createHash, createPublicKey, verify, type KeyObject } from 'node:crypto'
import { mkdirSync, readFileSync, renameSync, writeFileSync, unlinkSync } from 'node:fs'
import { join } from 'node:path'
import { homedir } from 'node:os'

/**
 * Keys that may sign index.json. More than one allows rotation: ship the new
 * key in a release, switch the CI secret once most installs have it, then drop
 * the old key.
 */
export const ADVISORY_UPDATE_PUBLIC_KEYS: readonly string[] = [
  // 2026-12-24
  '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEARGHSmP9Xdu+II2UsfvEOZ+V//5JPRNqrGvry6z8s20s=\n-----END PUBLIC KEY-----\n',
]

export const DEFAULT_UPDATE_URL = 'https://raw.githubusercontent.com/mopanc/depguard/advisory-update/'

/** How long a successful check is trusted before the index is fetched again. */
export const CHECK_INTERVAL_MS = 6 * 60 * 60 * 1000
const MAX_INDEX_BYTES = 1024 * 1024
const MAX_DELTA_BYTES = 32 * 1024 * 1024
const FETCH_TIMEOUT_MS = 15_000
export const FAILURE_BACKOFF_MS = 60 * 60 * 1000

export interface DeltaEntry {
  /** Database version (YYYY-MM-DD) the delta was computed against. */
  base: string
  file: string
  sha256: string
  bytes: number
  packages: number
}

export interface UpdateIndex {
  format: 1
  /** Database version (YYYY-MM-DD) the deltas bring an install up to. */
  version: string
  /** When the index was built. Used to refuse an older, replayed index. */
  generatedAt: string
  exceptions?: unknown
  deltas: DeltaEntry[]
}

export interface UpdateDelta {
  format: 1
  base: string
  version: string
  /** Compact entries, same shape as the packed dist/data/advisory-db.json. */
  packages: Record<string, unknown>
  removed: string[]
}

export interface VerifiedUpdate {
  index: UpdateIndex
  delta: UpdateDelta | null
}

type FetchFn = typeof globalThis.fetch

export interface UpdateOptions {
  /** Directory for the cached update. Default ~/.depguard/advisory-update */
  dir?: string
  /** Base URL that holds index.json. Default: the advisory-update branch. */
  baseUrl?: string
  /** PEM public keys accepted for index.json. Default: the compiled-in keys. */
  publicKeys?: readonly string[]
  fetcher?: FetchFn
  now?: () => number
  /** Deadline for the whole check (index and delta). Default 15 s. A one-shot CLI passes its wait so a slow network cannot keep the process alive. */
  timeoutMs?: number
}

export function updatesDisabled(env: NodeJS.ProcessEnv = process.env): boolean {
  const on = (v: string | undefined) => v !== undefined && v !== '' && v !== '0' && v.toLowerCase() !== 'false'
  return on(env.DEPGUARD_OFFLINE) || on(env.DEPGUARD_NO_UPDATE)
}

export function defaultUpdateDir(): string {
  return process.env.DEPGUARD_UPDATE_DIR || join(homedir(), '.depguard', 'advisory-update')
}

function resolve(options: UpdateOptions) {
  return {
    dir: options.dir ?? defaultUpdateDir(),
    baseUrl: (options.baseUrl ?? process.env.DEPGUARD_UPDATE_URL ?? DEFAULT_UPDATE_URL).replace(/\/?$/, '/'),
    publicKeys: options.publicKeys ?? ADVISORY_UPDATE_PUBLIC_KEYS,
    fetcher: options.fetcher ?? globalThis.fetch,
    now: options.now ?? Date.now,
    timeoutMs: options.timeoutMs ?? FETCH_TIMEOUT_MS,
  }
}

// --- verification ---------------------------------------------------------------------

const keyCache = new Map<string, KeyObject | null>()

function toKey(pem: string): KeyObject | null {
  if (!keyCache.has(pem)) {
    try {
      const key = createPublicKey(pem)
      keyCache.set(pem, key.asymmetricKeyType === 'ed25519' ? key : null)
    } catch {
      keyCache.set(pem, null)
    }
  }
  return keyCache.get(pem) ?? null
}

/** True when `signature` (base64) is a valid Ed25519 signature of `data` by one of `publicKeys`. */
export function verifySignature(data: Buffer, signature: string, publicKeys: readonly string[]): boolean {
  let sig: Buffer
  try {
    sig = Buffer.from(signature.trim(), 'base64')
  } catch {
    return false
  }
  if (sig.length !== 64) return false
  for (const pem of publicKeys) {
    const key = toKey(pem)
    if (!key) continue
    try {
      if (verify(null, data, key, sig)) return true
    } catch { /* try the next key */ }
  }
  return false
}

export function sha256(data: Buffer): string {
  return createHash('sha256').update(data).digest('hex')
}

const DATE = /^\d{4}-\d{2}-\d{2}$/

/** Parse and shape-check index.json. Returns null for anything unexpected. */
export function parseIndex(raw: Buffer): UpdateIndex | null {
  try {
    const v = JSON.parse(raw.toString('utf8')) as UpdateIndex
    if (v?.format !== 1 || !DATE.test(v.version) || typeof v.generatedAt !== 'string' || Number.isNaN(Date.parse(v.generatedAt))) return null
    if (!Array.isArray(v.deltas)) return null
    for (const d of v.deltas) {
      if (!d || !DATE.test(d.base) || typeof d.file !== 'string' || !/^[\w.-]+\.json$/.test(d.file) || !/^[0-9a-f]{64}$/.test(d.sha256)) return null
    }
    return v
  } catch {
    return null
  }
}

function parseDelta(raw: Buffer, entry: DeltaEntry, version: string): UpdateDelta | null {
  try {
    const v = JSON.parse(raw.toString('utf8')) as UpdateDelta
    if (v?.format !== 1 || v.base !== entry.base || v.version !== version) return null
    if (!v.packages || typeof v.packages !== 'object' || !Array.isArray(v.removed)) return null
    return v
  } catch {
    return null
  }
}

/**
 * The delta to apply on top of a bundled database dated `bundled`: the newest
 * one whose base is not newer than it. Every delta holds current values, so a
 * base older than the bundled copy is still correct, only larger. When the
 * bundled copy predates every base, the oldest delta is the closest we have.
 */
export function pickDelta(deltas: DeltaEntry[], bundled: string): DeltaEntry | null {
  if (!deltas.length) return null
  const sorted = [...deltas].sort((a, b) => a.base.localeCompare(b.base))
  let pick: DeltaEntry | null = null
  for (const d of sorted) if (d.base <= bundled) pick = d
  return pick ?? sorted[0]
}

// --- cache ----------------------------------------------------------------------------

interface State {
  checkedAt: number
  /** Bundled database version the cached delta was picked for. */
  bundled?: string
  generatedAt?: string
  deltaFile?: string
  /** Last failed attempt: retried after FAILURE_BACKOFF_MS, so an offline machine does not wait on every run. */
  failedAt?: number
}

function readState(dir: string): State | null {
  try {
    const s = JSON.parse(readFileSync(join(dir, 'state.json'), 'utf8')) as State
    return typeof s?.checkedAt === 'number' ? s : null
  } catch {
    return null
  }
}

function writeAtomic(path: string, data: Buffer | string): void {
  const tmp = `${path}.${process.pid}.${Math.random().toString(36).slice(2)}.tmp`
  writeFileSync(tmp, data)
  try {
    renameSync(tmp, path)
  } catch (err) {
    try { unlinkSync(tmp) } catch { /* ignore */ }
    throw err
  }
}

/**
 * Read the cached update and verify it again: signature of the index, hash of
 * the delta. Returns null when there is nothing usable or when the update is
 * not newer than the bundled database. Synchronous: called while the database
 * loads.
 */
export function readVerifiedUpdate(bundledVersion: string, options: UpdateOptions = {}): VerifiedUpdate | null {
  if (updatesDisabled()) return null
  const { dir, publicKeys } = resolve(options)
  try {
    const raw = readFileSync(join(dir, 'index.json'))
    const sig = readFileSync(join(dir, 'index.json.sig'), 'utf8')
    if (!verifySignature(raw, sig, publicKeys)) return null
    const index = parseIndex(raw)
    if (!index) return null
    if (DATE.test(bundledVersion) && index.version < bundledVersion) return null

    const entry = pickDelta(index.deltas, bundledVersion)
    if (!entry) return { index, delta: null }
    const deltaRaw = readFileSync(join(dir, entry.file))
    if (sha256(deltaRaw) !== entry.sha256) return null
    const delta = parseDelta(deltaRaw, entry, index.version)
    return delta ? { index, delta } : null
  } catch {
    return null
  }
}

async function fetchBytes(fetcher: FetchFn, url: string, max: number, signal: AbortSignal): Promise<Buffer | null> {
  const res = await fetcher(url, { signal, headers: { 'user-agent': 'depguard-cli' } })
  if (!res.ok) return null
  const declared = Number(res.headers.get('content-length') ?? 0)
  if (declared > max) return null
  const buf = Buffer.from(await res.arrayBuffer())
  return buf.length > max ? null : buf
}

export type RefreshResult = 'disabled' | 'fresh' | 'unchanged' | 'updated' | 'failed'

/**
 * Fetch the signed index and, when needed, the delta for `bundledVersion`.
 * Writes the cache only after both checks pass. Never throws.
 */
export async function refreshAdvisoryUpdate(bundledVersion: string, options: UpdateOptions & { force?: boolean } = {}): Promise<RefreshResult> {
  if (updatesDisabled()) return 'disabled'
  const { dir, baseUrl, publicKeys, fetcher, now, timeoutMs } = resolve(options)
  try {
    const state = readState(dir)
    const within = (at: number | undefined, ms: number) => at !== undefined && now() - at >= 0 && now() - at < ms
    if (!options.force && state) {
      if (within(state.failedAt, FAILURE_BACKOFF_MS)) return 'fresh'
      if (state.bundled === bundledVersion && within(state.checkedAt, CHECK_INTERVAL_MS)) return 'fresh'
    }
    const result = await fetchAndStore(dir, baseUrl, publicKeys, fetcher, now, state, bundledVersion, AbortSignal.timeout(timeoutMs))
    if (result === 'failed') {
      try {
        mkdirSync(dir, { recursive: true })
        writeAtomic(join(dir, 'state.json'), JSON.stringify({ ...(state ?? { checkedAt: 0 }), failedAt: now() }))
      } catch { /* read-only home: retry next time */ }
    }
    return result
  } catch {
    return 'failed'
  }
}

async function fetchAndStore(
  dir: string, baseUrl: string, publicKeys: readonly string[], fetcher: FetchFn, now: () => number,
  state: State | null, bundledVersion: string, signal: AbortSignal,
): Promise<RefreshResult> {
  try {
    const [raw, sigRaw] = await Promise.all([
      fetchBytes(fetcher, `${baseUrl}index.json`, MAX_INDEX_BYTES, signal),
      fetchBytes(fetcher, `${baseUrl}index.json.sig`, 1024, signal),
    ])
    if (!raw || !sigRaw) return 'failed'
    const sig = sigRaw.toString('utf8')
    if (!verifySignature(raw, sig, publicKeys)) return 'failed'
    const index = parseIndex(raw)
    if (!index) return 'failed'
    // A validly signed but older index (replayed by a mirror) must not undo a newer one.
    if (state?.generatedAt && Date.parse(index.generatedAt) < Date.parse(state.generatedAt)) return 'failed'

    mkdirSync(dir, { recursive: true })
    const entry = pickDelta(index.deltas, bundledVersion)
    let changed = state?.generatedAt !== index.generatedAt
    if (entry) {
      let have: Buffer | null = null
      try { have = readFileSync(join(dir, entry.file)) } catch { /* not cached */ }
      if (!have || sha256(have) !== entry.sha256) {
        const deltaRaw = await fetchBytes(fetcher, `${baseUrl}${entry.file}`, MAX_DELTA_BYTES, signal)
        if (!deltaRaw || sha256(deltaRaw) !== entry.sha256 || !parseDelta(deltaRaw, entry, index.version)) return 'failed'
        writeAtomic(join(dir, entry.file), deltaRaw)
        changed = true
      }
    }
    // Delta first, then the index that pins it: a crash in between leaves a cache that fails verification, not a wrong one.
    writeAtomic(join(dir, 'index.json'), raw)
    writeAtomic(join(dir, 'index.json.sig'), sig)
    if (state?.deltaFile && state.deltaFile !== entry?.file) {
      try { unlinkSync(join(dir, state.deltaFile)) } catch { /* already gone */ }
    }
    const next: State = { checkedAt: now(), bundled: bundledVersion, generatedAt: index.generatedAt, ...(entry ? { deltaFile: entry.file } : {}) }
    writeAtomic(join(dir, 'state.json'), JSON.stringify(next))
    return changed ? 'updated' : 'unchanged'
  } catch {
    return 'failed'
  }
}
