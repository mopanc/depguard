import type {
  CacheEntry,
  FetchFn,
  GitHubAdvisory,
  NpmDownloadsResponse,
  NpmPackageData,
  NpmVersionData,
  NpmSearchResult,
  NpmAdvisory,
} from './types.js'
import { readInParts } from './package-stream.js'
import { takeTurns } from './take-turns.js'
import { diskGet, diskSet, disableDiskCache, turnPath } from './disk-cache.js'

export { disableDiskCache }

const REGISTRY_URL = 'https://registry.npmjs.org'
const DOWNLOADS_URL = 'https://api.npmjs.org/downloads/point/last-week'
const SEARCH_URL = 'https://registry.npmjs.org/-/v1/search'
const ADVISORIES_URL = 'https://registry.npmjs.org/-/npm/v1/security/advisories/bulk'
const GITHUB_ADVISORIES_URL = 'https://api.github.com/advisories'

/**
 * Read GitHub token from environment (if available) for higher rate limits.
 * Token access is intentional — depguard needs it for GitHub Advisory API.
 */
function getGitHubToken(): string | null {
  try {
    return process.env.GITHUB_TOKEN || process.env.DEPGUARD_GITHUB_TOKEN || null
  } catch {
    return null
  }
}

const DEFAULT_TTL = 5 * 60 * 1000 // 5 minutes

/** Abort any single request after this long — one hung socket must not stall a whole audit */
const REQUEST_TIMEOUT_MS = 15_000
/** Retries for 429 / 5xx responses from npm endpoints */
const MAX_RETRIES = 3
const MAX_RETRY_DELAY_MS = 10_000
/** api.npmjs.org accepts up to 128 unscoped packages per bulk downloads lookup */
const BULK_DOWNLOADS_BATCH = 128

function withTimeout(init: RequestInit = {}): RequestInit {
  return { ...init, signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS) }
}

function isRetryable(status: number): boolean {
  return status === 429 || status >= 500
}

function retryDelayMs(res: Response, attempt: number): number {
  const retryAfter = Number(res.headers?.get?.('retry-after'))
  const ms = Number.isFinite(retryAfter) && retryAfter >= 0 ? retryAfter * 1000 : 1000 * 2 ** attempt
  return Math.min(ms, MAX_RETRY_DELAY_MS)
}

/**
 * fetch with a per-request timeout, retrying rate-limited (429) and server
 * error (5xx) responses with backoff. Returns the last response received.
 */
async function fetchWithRetry(fetcher: FetchFn, url: string, init: RequestInit = {}): Promise<Response> {
  for (let attempt = 0; ; attempt++) {
    const res = await fetcher(url, withTimeout(init))
    if (!isRetryable(res.status) || attempt >= MAX_RETRIES) return res
    await new Promise(resolve => setTimeout(resolve, retryDelayMs(res, attempt)))
  }
}

const cache = new Map<string, CacheEntry<unknown>>()

function getCached<T>(key: string): T | null {
  // Check in-memory first
  const entry = cache.get(key) as CacheEntry<T> | undefined
  if (entry) {
    if (Date.now() > entry.expiresAt) {
      cache.delete(key)
    } else {
      return entry.data
    }
  }
  // Fall back to disk cache (24h TTL)
  return diskGet<T>(key)
}

/** Packages kept in memory. The others are read again from the disk cache. */
const MAX_PACKAGES_IN_MEMORY = 30
const isPackage = (key: string) => key.startsWith('pkg:')
let cleaning: NodeJS.Timeout | null = null

/** Without this, an expired answer stayed in memory until somebody asked for it again. */
function dropOldEntries(): void {
  cleaning = null
  const now = Date.now()
  for (const [key, entry] of cache) if (now > entry.expiresAt) cache.delete(key)
  if (cache.size && !cleaning) cleaning = setTimeout(dropOldEntries, DEFAULT_TTL).unref()
}

function keepInMemory<T>(key: string, data: T, ttl = DEFAULT_TTL): void {
  if (isPackage(key)) {
    const kept = [...cache.keys()].filter(isPackage)
    for (const old of kept.slice(0, Math.max(0, kept.length - MAX_PACKAGES_IN_MEMORY + 1))) cache.delete(old)
  }
  cleaning ??= setTimeout(dropOldEntries, DEFAULT_TTL + 1000).unref()
  cache.set(key, { data, expiresAt: Date.now() + ttl })
}

function setCache<T>(key: string, data: T, ttl = DEFAULT_TTL): void {
  keepInMemory(key, data, ttl)
  // Also persist to disk for cross-session cache
  diskSet(key, data)
}

/** Clear the in-memory cache */
export function clearCache(): void {
  cache.clear()
}

/**
 * What depguard reads of npm's answer about a package. The whole answer has every version ever
 * published with its readme, exports, authors and more: 44 MB for prisma, which stayed in memory.
 * A field that a check starts to read must be added here, and to the types: tests/memory.test.ts
 * compares the checks on both.
 */
export function slimPackage(data: NpmPackageData): NpmPackageData {
  const slim = slimVersions()
  for (const [version, v] of Object.entries(data.versions ?? {})) slim.add(version, v)
  return slimFields(data, slim.versions)
}

function slimFields(data: NpmPackageData, versions: Record<string, NpmVersionData>): NpmPackageData {
  const { name, description, time, license, keywords, maintainers } = data
  for (const v of Object.values(versions)) v.name = name
  return { name, description, 'dist-tags': data['dist-tags'], time, license, keywords, maintainers, versions }
}

function slimVersions() {
  // Most versions repeat the scripts and dependencies of the one before: keep one copy
  const seen = new Map<string, unknown>()
  const once = <T>(value: T): T => {
    if (value === undefined || value === null) return value
    const text = JSON.stringify(value)
    if (!seen.has(text)) seen.set(text, value)
    return seen.get(text) as T
  }
  const versions: Record<string, NpmVersionData> = {}
  const add = (version: string, v: NpmVersionData): void => {
    const { attestations } = v.dist ?? {}
    versions[version] = {
      name: v.name,
      version,
      license: once(v.license),
      dependencies: once(v.dependencies),
      scripts: once(v.scripts),
      deprecated: once(v.deprecated),
      repository: once(typeof v.repository === 'object' && v.repository ? { url: v.repository.url } : v.repository),
      _npmUser: v._npmUser && once({ name: v._npmUser.name }),
      dist: attestations && once({ attestations: { provenance: Boolean(attestations.provenance || attestations.url) } }),
    }
  }
  return { versions, add }
}

/** npm's answer, slimmed while it arrives, so that it is never whole in memory. */
async function readPackage(res: Response): Promise<NpmPackageData> {
  if (!res.body) return slimPackage((await res.json()) as NpmPackageData)
  const fields: Record<string, unknown> = {}
  const slim = slimVersions()
  await readInParts(
    res.body as unknown as AsyncIterable<Uint8Array>,
    'versions',
    (key, value) => { fields[key] = value },
    (version, v) => slim.add(version, v as NpmVersionData),
  )
  return slimFields(fields as unknown as NpmPackageData, slim.versions)
}

const VERSION_FIELDS = ['license', 'dependencies', 'scripts', 'deprecated', 'repository', '_npmUser', 'dist'] as const

/** How a package is kept on disk: each different value once, and each version as positions in that list. */
interface StoredPackage {
  fields: Omit<NpmPackageData, 'versions'>
  values: unknown[]
  versions: Array<[version: string, ...positions: number[]]>
}

/** Versions mostly repeat each other: for prisma this is under 2 MB instead of 7, for every agent to read. */
export function toStored({ versions, ...fields }: NpmPackageData): StoredPackage {
  const values: unknown[] = []
  const positions = new Map<string, number>()
  const place = (value: unknown): number => {
    if (value === undefined) return -1
    const text = JSON.stringify(value)
    let at = positions.get(text)
    if (at === undefined) {
      at = values.push(value) - 1
      positions.set(text, at)
    }
    return at
  }
  return { fields, values, versions: Object.entries(versions).map(([version, v]) => [version, ...VERSION_FIELDS.map(f => place(v[f]))]) }
}

export function fromStored({ fields, values, versions }: StoredPackage): NpmPackageData {
  const all: Record<string, NpmVersionData> = {}
  for (const [version, ...positions] of versions) {
    const v: Record<string, unknown> = { name: fields.name, version }
    VERSION_FIELDS.forEach((f, i) => { if (positions[i] >= 0) v[f] = values[positions[i]] })
    all[version] = v as unknown as NpmVersionData
  }
  return { ...fields, versions: all }
}

/** Fetch package metadata from npm registry */
export async function fetchPackage(
  name: string,
  fetcher: FetchFn = globalThis.fetch,
): Promise<NpmPackageData | null> {
  const key = `pkg:${name}`
  // Not `pkg:`, which an older depguard on this computer writes in its own way
  const diskKey = `package:${name}`
  /** undefined when nothing is known, null when it was removed from npm. */
  const look = (): NpmPackageData | null | undefined => {
    const kept = cache.get(key) as CacheEntry<NpmPackageData> | undefined
    if (kept && Date.now() <= kept.expiresAt) return kept.data
    const stored = diskGet<StoredPackage>(diskKey)
    if (stored) {
      const data = fromStored(stored)
      keepInMemory(key, data)
      return data
    }
    return wasRemoved(name) ? null : undefined
  }
  const known = look()
  if (known !== undefined) return known

  const get = async (): Promise<NpmPackageData | null> => {
    try {
      const res = await fetchWithRetry(fetcher, `${REGISTRY_URL}/${encodeURIComponent(name)}`, {
        headers: { 'Accept': 'application/json' },
      })
      if (!res.ok) return null
      const data = await readPackage(res)
      // npm still answers for a package that was removed: dates, and no versions
      if (!Object.keys(data.versions ?? {}).length) {
        setCache(`removed:${name}`, true)
        return null
      }
      keepInMemory(key, data)
      diskSet(diskKey, toStored(data))
      return data
    } catch {
      return null
    }
  }
  const turn = fetcher === globalThis.fetch ? turnPath(diskKey) : null
  return turn ? takeTurns(turn, look, get) : get()
}

/** Whether the last look at this package found it removed from npm, with no version left to install. */
export function wasRemoved(name: string): boolean {
  return getCached<boolean>(`removed:${name}`) === true
}

/**
 * Whether a package can be installed from the npm registry: true, false (404, or removed), or null
 * when the registry could not be reached. `fetchPackage` returns null for both of the last two.
 */
export async function packageExists(name: string, fetcher: FetchFn = globalThis.fetch): Promise<boolean | null> {
  if (wasRemoved(name)) return false
  try {
    const encoded = name.startsWith('@') ? '@' + encodeURIComponent(name.slice(1)) : encodeURIComponent(name)
    const res = await fetcher(`${REGISTRY_URL}/${encoded}`, { method: 'HEAD' })
    if (res.ok) return true
    return res.status === 404 ? false : null
  } catch {
    return null
  }
}

/**
 * Fetch weekly download count.
 * Throws when the count cannot be determined (rate limit, network, timeout) so
 * callers can tell "unknown" apart from a genuine 0. A 404 means npm has no
 * download stats for the package, which is a real answer: 0.
 */
export async function fetchDownloads(
  name: string,
  fetcher: FetchFn = globalThis.fetch,
): Promise<number> {
  const key = `dl:${name}`
  const cached = getCached<number>(key)
  if (cached !== null) return cached

  const res = await fetchWithRetry(fetcher, `${DOWNLOADS_URL}/${encodeURIComponent(name)}`, {
    headers: { 'Accept': 'application/json' },
  })
  if (res.status === 404) return 0
  if (!res.ok) throw new Error(`npm downloads API returned HTTP ${res.status} for ${name}`)
  const data = (await res.json()) as NpmDownloadsResponse
  setCache(key, data.downloads)
  return data.downloads
}

/**
 * Fetch weekly download counts for many packages, using the bulk endpoint for
 * unscoped names (scoped names are not supported in bulk and go one by one).
 * Results are cached, so a later fetchDownloads() for the same name is free.
 *
 * Returns only the names whose count was determined. A name absent from the
 * map means "unknown", never 0.
 */
export async function fetchBulkDownloads(
  names: string[],
  fetcher: FetchFn = globalThis.fetch,
): Promise<Map<string, number>> {
  const result = new Map<string, number>()
  const unscoped: string[] = []
  const scoped: string[] = []

  for (const name of new Set(names)) {
    const cached = getCached<number>(`dl:${name}`)
    if (cached !== null) result.set(name, cached)
    else (name.startsWith('@') ? scoped : unscoped).push(name)
  }

  for (let i = 0; i < unscoped.length; i += BULK_DOWNLOADS_BATCH) {
    const batch = unscoped.slice(i, i + BULK_DOWNLOADS_BATCH)
    // A single-name "bulk" lookup returns the non-keyed response shape
    if (batch.length === 1) {
      scoped.push(batch[0])
      continue
    }
    try {
      const res = await fetchWithRetry(fetcher, `${DOWNLOADS_URL}/${batch.map(encodeURIComponent).join(',')}`, {
        headers: { 'Accept': 'application/json' },
      })
      if (!res.ok) continue
      const data = (await res.json()) as Record<string, NpmDownloadsResponse | null>
      for (const name of batch) {
        if (!(name in data)) continue
        // null = npm has no stats for this name, same meaning as a 404
        const downloads = data[name]?.downloads ?? 0
        setCache(`dl:${name}`, downloads)
        result.set(name, downloads)
      }
    } catch {
      // Leave this batch unresolved — absent names are reported as unknown
    }
  }

  for (const name of scoped) {
    try {
      result.set(name, await fetchDownloads(name, fetcher))
    } catch {
      // Unknown — leave absent
    }
  }

  return result
}

export const SEARCH_UNAVAILABLE = 'npm search did not answer, so nothing was searched. Try again later'

/** Search npm. Throws when npm does not answer, so callers can tell that apart from no matches. */
export async function searchPackages(
  keywords: string,
  limit = 10,
  fetcher: FetchFn = globalThis.fetch,
): Promise<NpmSearchResult> {
  const key = `search:${keywords}:${limit}`
  const cached = getCached<NpmSearchResult>(key)
  if (cached) return cached

  try {
    const params = new URLSearchParams({ text: keywords, size: String(limit) })
    const res = await fetchWithRetry(fetcher, `${SEARCH_URL}?${params}`, {
      headers: { 'Accept': 'application/json' },
    })
    if (!res.ok) throw new Error(SEARCH_UNAVAILABLE)
    const data = (await res.json()) as NpmSearchResult
    setCache(key, data)
    return data
  } catch {
    throw new Error(SEARCH_UNAVAILABLE)
  }
}

/**
 * Fetch security advisories for a package via the bulk endpoint.
 * Throws when npm does not answer, so callers can tell "unknown" from "none".
 */
export async function fetchAdvisories(
  name: string,
  version: string,
  fetcher: FetchFn = globalThis.fetch,
): Promise<NpmAdvisory[]> {
  const key = `adv:${name}@${version}`
  const cached = getCached<NpmAdvisory[]>(key)
  if (cached) return cached

  const res = await fetchWithRetry(fetcher, ADVISORIES_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ [name]: [version] }),
  })
  if (!res.ok) throw new Error(`npm advisories API returned HTTP ${res.status} for ${name}`)
  const data = (await res.json()) as Record<string, NpmAdvisory[]>
  const advisories = data[name] ?? []
  setCache(key, advisories)
  return advisories
}

/**
 * Fetch security advisories for many packages at once via the npm bulk endpoint.
 * Accepts a Map<name, version> and sends them in batches (max 100 per request)
 * to avoid payload limits. Returns a Map<name, NpmAdvisory[]>.
 *
 * This is far more efficient than calling fetchAdvisories per package —
 * the npm bulk endpoint is designed for exactly this use case.
 *
 * A name absent from the map has no known advisory, unless it was added to `unchecked`:
 * npm did not answer for it, which is not the same as clean.
 */
export async function fetchBulkAdvisories(
  packages: Map<string, string>,
  fetcher: FetchFn = globalThis.fetch,
  unchecked?: Set<string>,
): Promise<Map<string, NpmAdvisory[]>> {
  const result = new Map<string, NpmAdvisory[]>()
  if (packages.size === 0) return result

  // Check cache first, collect uncached
  const uncached = new Map<string, string>()
  for (const [name, version] of packages) {
    const key = `adv:${name}@${version}`
    const cached = getCached<NpmAdvisory[]>(key)
    if (cached) {
      if (cached.length > 0) result.set(name, cached)
    } else {
      uncached.set(name, version)
    }
  }

  if (uncached.size === 0) return result

  // Batch into chunks of 100 to avoid payload limits
  const BATCH_SIZE = 100
  const entries = [...uncached.entries()]

  for (let i = 0; i < entries.length; i += BATCH_SIZE) {
    const batch = entries.slice(i, i + BATCH_SIZE)
    const body: Record<string, string[]> = {}
    for (const [name, version] of batch) {
      body[name] = [version]
    }

    try {
      const res = await fetchWithRetry(fetcher, ADVISORIES_URL, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      })
      if (!res.ok) throw new Error(`npm advisories API returned HTTP ${res.status}`)

      const data = (await res.json()) as Record<string, NpmAdvisory[]>

      // Cache and collect results
      for (const [name, version] of batch) {
        const advisories = data[name] ?? []
        setCache(`adv:${name}@${version}`, advisories)
        if (advisories.length > 0) {
          result.set(name, advisories)
        }
      }
    } catch {
      for (const [name] of batch) unchecked?.add(name)
    }
  }

  return result
}

/** Track GitHub rate limit state */
let githubRateLimitRemaining = 60
let githubRateLimitReset = 0
let githubRateLimitExhausted = false

/** Check if GitHub rate limit has been exhausted during this session */
export function isGitHubRateLimited(): boolean {
  return githubRateLimitExhausted
}

/** Get remaining GitHub API calls */
export function getGitHubRateLimit(): { remaining: number; resetAt: number; exhausted: boolean } {
  return {
    remaining: githubRateLimitRemaining,
    resetAt: githubRateLimitReset,
    exhausted: githubRateLimitExhausted,
  }
}

/** Fetch security advisories from GitHub Advisory Database. Empty when GitHub does not answer. */
export async function fetchGitHubAdvisories(name: string, fetcher: FetchFn = globalThis.fetch): Promise<GitHubAdvisory[]> {
  return (await lookupGitHubAdvisories(name, fetcher)) ?? []
}

/** Same lookup, but null when GitHub did not answer, so "unknown" is not read as "none". */
export async function lookupGitHubAdvisories(
  name: string,
  fetcher: FetchFn = globalThis.fetch,
): Promise<GitHubAdvisory[] | null> {
  const key = `ghsa:${name}`
  const cached = getCached<GitHubAdvisory[]>(key)
  if (cached) return cached

  // Skip GitHub if rate limited (reserve 5 requests as buffer)
  if (githubRateLimitRemaining <= 5 && Date.now() / 1000 < githubRateLimitReset) {
    githubRateLimitExhausted = true
    return null
  }

  try {
    const params = new URLSearchParams({
      ecosystem: 'npm',
      affects: name,
      per_page: '30',
    })
    const token = getGitHubToken()
    const headers: Record<string, string> = { 'Accept': 'application/vnd.github+json' }
    if (token) headers['Authorization'] = `Bearer ${token}`

    const res = await fetcher(`${GITHUB_ADVISORIES_URL}?${params}`, withTimeout({ headers }))

    // Track rate limit from response headers
    const remaining = res.headers?.get?.('x-ratelimit-remaining')
    const reset = res.headers?.get?.('x-ratelimit-reset')
    if (remaining) {
      const parsed = parseInt(remaining, 10)
      if (!isNaN(parsed)) githubRateLimitRemaining = parsed
    }
    if (reset) {
      const parsed = parseInt(reset, 10)
      if (!isNaN(parsed)) githubRateLimitReset = parsed
    }

    if (!res.ok) return null
    const data = (await res.json()) as GitHubAdvisory[]
    if (!Array.isArray(data)) return null
    setCache(key, data)
    return data
  } catch {
    return null
  }
}
