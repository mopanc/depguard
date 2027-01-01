import { readFileSync, writeFileSync, mkdirSync, existsSync, readdirSync, renameSync, statSync, unlinkSync } from 'node:fs'
import { join } from 'node:path'
import { homedir } from 'node:os'
import { createHash } from 'node:crypto'

const CACHE_DIR = process.env.DEPGUARD_CACHE_DIR || join(homedir(), '.depguard', 'cache')
const DEFAULT_TTL = 24 * 60 * 60 * 1000 // 24 hours

let diskCacheEnabled = true

/** Disable disk cache (used in tests) */
export function disableDiskCache(): void {
  diskCacheEnabled = false
}

/** Enable disk cache */
export function enableDiskCache(): void {
  diskCacheEnabled = true
}

interface DiskCacheEntry<T> {
  data: T
  expiresAt: number
  createdAt: string
}

function ensureCacheDir(): void {
  if (!existsSync(CACHE_DIR)) {
    mkdirSync(CACHE_DIR, { recursive: true })
  }
}

function cacheKey(key: string): string {
  return createHash('sha256').update(key).digest('hex').slice(0, 16)
}

function cachePath(key: string): string {
  return join(CACHE_DIR, `${cacheKey(key)}.json`)
}

/** The file that says somebody is getting this, or null without a disk cache. See take-turns.ts. */
export function turnPath(key: string): string | null {
  return diskCacheEnabled ? join(CACHE_DIR, `${cacheKey(key)}.turn`) : null
}

/** Read from disk cache. Returns null if missing or expired. */
export function diskGet<T>(key: string): T | null {
  if (!diskCacheEnabled) return null
  try {
    const path = cachePath(key)
    if (!existsSync(path)) return null

    const raw = readFileSync(path, 'utf-8')
    const entry = JSON.parse(raw) as DiskCacheEntry<T>

    if (Date.now() > entry.expiresAt) {
      return null
    }

    return entry.data
  } catch {
    return null
  }
}

/** Write to disk cache with TTL (default 24h, and no longer: cleanupDiskCache removes older files). */
export function diskSet<T>(key: string, data: T, ttl = DEFAULT_TTL): void {
  if (!diskCacheEnabled) return
  try {
    ensureCacheDir()
    const entry: DiskCacheEntry<T> = {
      data,
      expiresAt: Date.now() + Math.min(ttl, DEFAULT_TTL),
      createdAt: new Date().toISOString(),
    }
    // Whole or not at all: another agent may be reading it
    const path = cachePath(key)
    const whole = `${path}.${process.pid}.tmp`
    try {
      writeFileSync(whole, JSON.stringify(entry), 'utf-8')
      renameSync(whole, path)
    } catch (err) {
      try { unlinkSync(whole) } catch { /* never written */ }
      throw err
    }
  } catch {
    // Silently fail — cache is best-effort
  }
}

/**
 * Remove expired cache files from disk. Goes by the date of each file and does not open it:
 * reading them all at startup made the MCP server take hundreds of MiB it never gave back.
 */
export function cleanupDiskCache(): number {
  if (!diskCacheEnabled) return 0
  try {
    if (!existsSync(CACHE_DIR)) return 0
    const files = readdirSync(CACHE_DIR).filter(f => /\.(json|tmp|turn)$/.test(f))
    let removed = 0
    for (const file of files) {
      try {
        const path = join(CACHE_DIR, file)
        if (Date.now() > statSync(path).mtimeMs + DEFAULT_TTL) {
          unlinkSync(path)
          removed++
        }
      } catch {
        // Gone already, or not ours to remove
      }
    }
    return removed
  } catch {
    return 0
  }
}
