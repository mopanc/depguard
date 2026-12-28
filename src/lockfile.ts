/**
 * Lock file parser — extracts all installed dependencies (direct + transitive).
 *
 * Supports package-lock.json (npm), pnpm-lock.yaml (pnpm),
 * yarn.lock (yarn classic + berry), and bun.lock (bun).
 * Used by sweep to distinguish true phantom deps from legitimate transitive deps.
 *
 * Zero dependencies — only Node.js built-ins.
 */

import { readFileSync, existsSync } from 'node:fs'
import { join } from 'node:path'

/**
 * Get all installed dependency names from the project's lock file.
 * Returns direct + transitive deps. Falls back to empty set if no lock file found.
 */
export function getAllInstalledDeps(projectPath: string): Set<string> {
  // Try npm first, then pnpm, yarn, bun
  const npmLock = join(projectPath, 'package-lock.json')
  if (existsSync(npmLock)) {
    return parsePackageLock(npmLock)
  }

  const pnpmLock = join(projectPath, 'pnpm-lock.yaml')
  if (existsSync(pnpmLock)) {
    return parsePnpmLock(pnpmLock)
  }

  const yarnLock = join(projectPath, 'yarn.lock')
  if (existsSync(yarnLock)) {
    return parseYarnLock(yarnLock)
  }

  const bunLock = join(projectPath, 'bun.lock')
  if (existsSync(bunLock)) {
    return parseBunLock(bunLock)
  }

  // No lock file — return empty (sweep will use node_modules scan as fallback)
  return new Set()
}

/**
 * Get all installed dependencies with their resolved versions from the lock file.
 * Returns Map<name, version> for direct + transitive deps.
 * Falls back to empty map if no lock file found.
 */
export function getAllInstalledVersions(projectPath: string): Map<string, string> {
  const npmLock = join(projectPath, 'package-lock.json')
  if (existsSync(npmLock)) {
    return parsePackageLockVersions(npmLock)
  }

  const pnpmLock = join(projectPath, 'pnpm-lock.yaml')
  if (existsSync(pnpmLock)) {
    return parsePnpmLockVersions(pnpmLock)
  }

  const yarnLock = join(projectPath, 'yarn.lock')
  if (existsSync(yarnLock)) {
    return parseYarnLockVersions(yarnLock)
  }

  const bunLock = join(projectPath, 'bun.lock')
  if (existsSync(bunLock)) {
    return parseBunLockVersions(bunLock)
  }

  return new Map()
}

/**
 * Build a parent map for the project: for each installed package
 * (direct or transitive), the set of direct dependencies declared in
 * package.json that ultimately pull it into the install tree via the
 * lockfile graph.
 *
 * A direct dep maps to a singleton set containing itself. A transitive
 * pulled by multiple direct deps appears with all of them as parents.
 *
 * Currently supports npm package-lock.json v2/v3. Other lockfile
 * formats return an empty map. Returns an empty map on parse error or
 * when the lockfile is missing.
 *
 * Used by remediate to answer "which direct dep should I bump to fix
 * this transitive vuln?" — the most common practical question when an
 * `npm install` reports dozens of transitive vulnerabilities.
 */
export function getDependencyParents(projectPath: string): Map<string, Set<string>> {
  const npmLock = join(projectPath, 'package-lock.json')
  if (!existsSync(npmLock)) return new Map()

  try {
    const raw = readFileSync(npmLock, 'utf-8')
    const lock = JSON.parse(raw) as {
      packages?: Record<string, {
        version?: string
        dependencies?: Record<string, string>
        devDependencies?: Record<string, string>
        optionalDependencies?: Record<string, string>
        peerDependencies?: Record<string, string>
      }>
    }

    if (!lock.packages) return new Map()

    // Build a name -> declared-children map from the deduped `packages`
    // entries. Every node_modules/X entry's dependencies field lists the
    // direct children of X. Nested node_modules/X/node_modules/Y entries
    // exist when npm cannot dedupe; treat their dependencies as if they
    // belong to Y at the top of node_modules.
    const childrenOf = new Map<string, Set<string>>()
    for (const [key, entry] of Object.entries(lock.packages)) {
      if (!key) continue // skip the root entry; we read it separately

      // Take the last path segment as the package name (handles nested
      // node_modules/A/node_modules/B → "B").
      const segments = key.split('node_modules/').filter(Boolean)
      const name = segments[segments.length - 1]
      if (!name) continue

      const children = new Set<string>([
        ...Object.keys(entry.dependencies ?? {}),
        ...Object.keys(entry.optionalDependencies ?? {}),
      ])

      const existing = childrenOf.get(name)
      if (existing) {
        for (const c of children) existing.add(c)
      } else {
        childrenOf.set(name, children)
      }
    }

    // Direct deps come from the root entry. devDependencies and
    // optionalDependencies are included so a vuln pulled in only via a
    // dev tool (eslint plugins, etc) is still attributed to its direct
    // dep instead of looking like an orphan.
    const root = lock.packages['']
    if (!root) return new Map()
    const directDeps = new Set<string>([
      ...Object.keys(root.dependencies ?? {}),
      ...Object.keys(root.devDependencies ?? {}),
      ...Object.keys(root.optionalDependencies ?? {}),
    ])

    const parents = new Map<string, Set<string>>()

    // BFS from each direct dep, recording it as a parent of every node
    // reachable from it. A `visited` per-direct guards against cycles.
    for (const direct of directDeps) {
      const queue: string[] = [direct]
      const visitedFromThisRoot = new Set<string>()
      while (queue.length > 0) {
        const node = queue.shift() as string
        if (visitedFromThisRoot.has(node)) continue
        visitedFromThisRoot.add(node)

        const parentSet = parents.get(node) ?? new Set<string>()
        parentSet.add(direct)
        parents.set(node, parentSet)

        const children = childrenOf.get(node)
        if (children) {
          for (const child of children) {
            if (!visitedFromThisRoot.has(child)) queue.push(child)
          }
        }
      }
    }

    return parents
  } catch {
    return new Map()
  }
}

/**
 * Parse npm's package-lock.json (v2/v3 format) — names + resolved versions.
 */
function parsePackageLockVersions(lockPath: string): Map<string, string> {
  const deps = new Map<string, string>()

  try {
    const raw = readFileSync(lockPath, 'utf-8')
    const lock = JSON.parse(raw)

    // v2/v3 format uses "packages" with "node_modules/" prefixed keys
    if (lock.packages) {
      for (const [key, entry] of Object.entries(lock.packages)) {
        if (!key || key === '') continue // root entry
        const name = key.replace(/^node_modules\//, '')
        if (name.includes('node_modules/')) continue // skip nested
        const version = (entry as { version?: string }).version
        if (version) deps.set(name, version)
      }
    }

    // v1 fallback
    if (deps.size === 0 && lock.dependencies) {
      collectV1DepsVersions(lock.dependencies, deps)
    }
  } catch { /* silently return empty map */ }

  return deps
}

/**
 * Recursively collect dependency name+version from v1 package-lock format.
 */
function collectV1DepsVersions(
  depsObj: Record<string, { version?: string; dependencies?: Record<string, unknown> }>,
  result: Map<string, string>,
): void {
  for (const [name, spec] of Object.entries(depsObj)) {
    if (spec.version) result.set(name, spec.version)
    if (spec.dependencies) {
      collectV1DepsVersions(spec.dependencies as typeof depsObj, result)
    }
  }
}

/**
 * Parse pnpm's pnpm-lock.yaml — names + resolved versions.
 */
function parsePnpmLockVersions(lockPath: string): Map<string, string> {
  const deps = new Map<string, string>()

  try {
    const raw = readFileSync(lockPath, 'utf-8')
    const lines = raw.split('\n')

    let inPackages = false
    for (const line of lines) {
      if (line === 'packages:') {
        inPackages = true
        continue
      }
      if (inPackages && !line.startsWith(' ') && !line.startsWith('/') && line.trim() !== '') {
        inPackages = false
        continue
      }

      if (inPackages) {
        const match = line.match(/^\s+'?\/?(@[^@]+\/[^@]+|[^@/][^@]*)@([^:]+):?/)
        if (match) {
          deps.set(match[1], match[2])
        }
      }
    }
  } catch { /* silently return empty map */ }

  return deps
}

/**
 * Parse npm's package-lock.json (v2/v3 format).
 */
function parsePackageLock(lockPath: string): Set<string> {
  const deps = new Set<string>()

  try {
    const raw = readFileSync(lockPath, 'utf-8')
    const lock = JSON.parse(raw)

    // v2/v3 format uses "packages" with "node_modules/" prefixed keys
    if (lock.packages) {
      for (const key of Object.keys(lock.packages)) {
        if (!key || key === '') continue // root entry
        // key format: "node_modules/@scope/pkg" or "node_modules/pkg"
        const name = key.replace(/^node_modules\//, '')
        // Skip nested node_modules (e.g., "node_modules/a/node_modules/b")
        if (name.includes('node_modules/')) continue
        deps.add(name)
      }
    }

    // v1 fallback: uses "dependencies" object
    if (deps.size === 0 && lock.dependencies) {
      collectV1Deps(lock.dependencies, deps)
    }
  } catch { /* silently return empty set */ }

  return deps
}

/**
 * Recursively collect dependency names from v1 package-lock format.
 */
function collectV1Deps(
  depsObj: Record<string, { version?: string; dependencies?: Record<string, unknown> }>,
  result: Set<string>,
): void {
  for (const [name, spec] of Object.entries(depsObj)) {
    result.add(name)
    if (spec.dependencies) {
      collectV1Deps(spec.dependencies as typeof depsObj, result)
    }
  }
}

/**
 * Parse pnpm's pnpm-lock.yaml (simple extraction, no YAML parser needed).
 */
function parsePnpmLock(lockPath: string): Set<string> {
  const deps = new Set<string>()

  try {
    const raw = readFileSync(lockPath, 'utf-8')
    const lines = raw.split('\n')

    // pnpm-lock.yaml v6+ uses "packages:" section with keys like "/pkg@version"
    let inPackages = false
    for (const line of lines) {
      if (line === 'packages:') {
        inPackages = true
        continue
      }
      if (inPackages && !line.startsWith(' ') && !line.startsWith('/') && line.trim() !== '') {
        inPackages = false
        continue
      }

      if (inPackages) {
        // Match package entries: "  /pkg@version:" or "  /@scope/pkg@version:"
        const match = line.match(/^\s+'?\/?(@[^@]+\/[^@]+|[^@/][^@]*)@/)
        if (match) {
          deps.add(match[1])
        }
      }
    }
  } catch { /* silently return empty set */ }

  return deps
}

/**
 * Parse yarn.lock (classic v1 + berry v2+).
 * Format: package entries like `pkg@^range:` followed by indented `version "x.y.z"`.
 * Works for both yarn classic and berry — the version line format is the same.
 */
function parseYarnLock(lockPath: string): Set<string> {
  const deps = new Set<string>()

  try {
    const raw = readFileSync(lockPath, 'utf-8')
    const lines = raw.split('\n')

    for (const line of lines) {
      // Skip comments and empty lines
      if (line.startsWith('#') || line.trim() === '') continue

      // Package entry lines are not indented and contain @ + colon
      // Examples: `express@^4.18.0:` or `"@babel/core@^7.0.0":` or `"@babel/core@^7.0.0", "@babel/core@^7.12.0":`
      if (!line.startsWith(' ') && line.includes('@') && line.endsWith(':')) {
        const name = extractYarnPackageName(line)
        if (name) deps.add(name)
      }
    }
  } catch { /* silently return empty set */ }

  return deps
}

/**
 * Parse yarn.lock — names + resolved versions.
 */
function parseYarnLockVersions(lockPath: string): Map<string, string> {
  const deps = new Map<string, string>()

  try {
    const raw = readFileSync(lockPath, 'utf-8')
    const lines = raw.split('\n')

    let currentName: string | null = null
    for (const line of lines) {
      if (line.startsWith('#') || line.trim() === '') continue

      if (!line.startsWith(' ') && line.includes('@') && line.endsWith(':')) {
        currentName = extractYarnPackageName(line)
        // berry protocol entries (patch:, workspace:, portal:) duplicate or are not registry installs
        if (currentName?.includes(':')) currentName = null
      } else if (currentName) {
        // classic: `  version "1.2.3"`   berry: `  version: 1.2.3`
        const versionMatch = line.match(/^\s+version:?\s+"?([^"\s]+)"?\s*$/)
        if (versionMatch) {
          if (/^\d/.test(versionMatch[1]) && !versionMatch[1].includes('use.local')) {
            deps.set(currentName, versionMatch[1])
          }
          currentName = null
        }
      }
    }
  } catch { /* silently return empty map */ }

  return deps
}

/**
 * Extract package name from a yarn.lock entry line.
 * Handles: `pkg@^1.0.0:`, `"@scope/pkg@^1.0.0":`, `"pkg@^1.0.0", "pkg@^2.0.0":`
 */
function extractYarnPackageName(line: string): string | null {
  // Remove trailing colon
  const entry = line.replace(/:$/, '').trim()

  // Take the first specifier (before any comma for multi-range entries)
  const first = entry.split(',')[0].trim()

  // Remove surrounding quotes
  const unquoted = first.replace(/^"/, '').replace(/"$/, '')

  // Extract name: everything before the last @version
  // For scoped: @scope/pkg@^1.0.0 → @scope/pkg
  // For regular: pkg@^1.0.0 → pkg
  const atIdx = unquoted.lastIndexOf('@')
  if (atIdx <= 0) return null // no @ or starts with @ but no version part

  const name = unquoted.substring(0, atIdx)
  return name || null
}

/**
 * Parse bun's bun.lock (JSONC format).
 * The packages object maps package names to arrays: ["name@version", ...].
 */
function parseBunLock(lockPath: string): Set<string> {
  const deps = new Set<string>()

  try {
    const raw = readFileSync(lockPath, 'utf-8')
    const lock = JSON.parse(stripJsoncComments(raw))

    if (lock.packages && typeof lock.packages === 'object') {
      for (const key of Object.keys(lock.packages)) {
        deps.add(key)
      }
    }
  } catch { /* silently return empty set */ }

  return deps
}

/**
 * Parse bun's bun.lock — names + resolved versions.
 * Package entries: `"name": ["name@version", ...]`
 */
function parseBunLockVersions(lockPath: string): Map<string, string> {
  const deps = new Map<string, string>()

  try {
    const raw = readFileSync(lockPath, 'utf-8')
    const lock = JSON.parse(stripJsoncComments(raw))

    if (lock.packages && typeof lock.packages === 'object') {
      for (const [key, value] of Object.entries(lock.packages)) {
        if (!Array.isArray(value) || value.length === 0) continue
        const spec = value[0] as string
        // spec format: "name@version" or "name@github:..." or "name@workspace:..."
        const version = extractBunVersion(spec)
        if (version) deps.set(key, version)
      }
    }
  } catch { /* silently return empty map */ }

  return deps
}

/**
 * Extract version from a bun.lock package spec like "express@4.21.1" or "@types/node@25.0.0".
 * Returns null for non-semver specs (workspace:, github:, etc).
 */
function extractBunVersion(spec: string): string | null {
  // For scoped packages (@scope/name@version), skip past the first @
  const searchFrom = spec.startsWith('@') ? spec.indexOf('/') : 0
  if (searchFrom < 0) return null

  const atIdx = spec.indexOf('@', searchFrom + 1)
  if (atIdx < 0) return null

  const version = spec.substring(atIdx + 1)
  // Skip non-semver specifiers (github:, workspace:, etc)
  if (version.includes(':')) return null
  return version || null
}

/**
 * Strip JSONC comments (// and /* ... *\/) for bun.lock parsing.
 * Bun.lock is JSONC (like tsconfig.json) — may contain trailing commas and comments.
 */
function stripJsoncComments(text: string): string {
  let result = ''
  let i = 0
  let inString = false

  while (i < text.length) {
    // Track string boundaries — count preceding backslashes to handle escaped quotes correctly.
    // `"\\"` is an escaped backslash followed by a real quote (even number of backslashes).
    // `"\\\"` is an escaped backslash + escaped quote (odd number).
    if (text[i] === '"') {
      let backslashes = 0
      let k = i - 1
      while (k >= 0 && text[k] === '\\') { backslashes++; k-- }
      if (backslashes % 2 === 0) {
        inString = !inString
      }
      result += text[i]
      i++
      continue
    }

    if (inString) {
      result += text[i]
      i++
      continue
    }

    // Line comment
    if (text[i] === '/' && text[i + 1] === '/') {
      while (i < text.length && text[i] !== '\n') i++
      continue
    }

    // Block comment
    if (text[i] === '/' && text[i + 1] === '*') {
      i += 2
      while (i < text.length && !(text[i] === '*' && text[i + 1] === '/')) i++
      if (i < text.length) i += 2
      continue
    }

    // Trailing commas before } or ] — skip them
    if (text[i] === ',') {
      let j = i + 1
      while (j < text.length && (text[j] === ' ' || text[j] === '\t' || text[j] === '\n' || text[j] === '\r')) j++
      if (j < text.length && (text[j] === '}' || text[j] === ']')) {
        i++
        continue
      }
    }

    result += text[i]
    i++
  }

  return result
}

/** One installed (name, version) pair as recorded in a lock file. */
export interface InstalledPackage {
  name: string
  version: string
  /** npm only: install path relative to the project, e.g. node_modules/a/node_modules/b */
  path?: string
  /** npm only: the lock file records that this version declares install scripts */
  hasInstallScript?: boolean
}

/** Lock file basenames understood by parseLockfilePackages, in precedence order. */
export const LOCKFILE_NAMES = ['package-lock.json', 'npm-shrinkwrap.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lock'] as const

/**
 * Every installed (name, version) pair for a project, read from its lock file.
 * Picks the lock file the package manager itself would use: npm-shrinkwrap.json
 * over package-lock.json, then pnpm, yarn and bun. [] when there is none.
 */
export function getInstalledPackages(projectPath: string): InstalledPackage[] {
  const name = findLockfile(projectPath)
  return name ? parseLockfilePackages(join(projectPath, name)) : []
}

/** Name of the lock file the package manager would use, or undefined when there is none. */
export function findLockfile(projectPath: string): string | undefined {
  return ['npm-shrinkwrap.json', 'package-lock.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lock']
    .find(name => existsSync(join(projectPath, name)))
}

/** True only for an npm lock file that was read and records no package at all. */
export function isEmptyNpmLock(lockPath: string): boolean {
  if (!/(?:package-lock|npm-shrinkwrap)\.json$/.test(lockPath)) return false
  try {
    const lock = JSON.parse(readFileSync(lockPath, 'utf-8')) as { packages?: Record<string, unknown>; dependencies?: Record<string, unknown> }
    if (!lock.packages && !lock.dependencies) return false
    return Object.keys(lock.packages ?? {}).every(key => key === '') && Object.keys(lock.dependencies ?? {}).length === 0
  } catch {
    return false
  }
}

/**
 * Every (name, version) pair in a lock file, including nested and duplicate
 * copies of the same package. Unlike getAllInstalledVersions (one version per
 * name, nested npm copies skipped), this is what an exposure check needs: a
 * malicious version hidden at node_modules/a/node_modules/b must not be missed.
 *
 * Dispatches on the file's basename. Returns [] on unknown formats or parse errors:
 * use readLockfilePackages to tell those apart from a lock file with no packages.
 */
export function parseLockfilePackages(lockPath: string): InstalledPackage[] {
  return readLockfilePackages(lockPath) ?? []
}

/** What every lock file of a format has, also one that lists no package. */
const LOCK_MARKER: Record<string, RegExp> = {
  'pnpm-lock.yaml': /^lockfileVersion:/m,
  'yarn.lock': /^# yarn lockfile|^__metadata:/m,
}

/** Same as parseLockfilePackages, but null when the file could not be read as a lock file. A blank file lists nothing. */
export function readLockfilePackages(lockPath: string): InstalledPackage[] | null {
  const base = lockPath.split(/[\\/]/).pop() ?? ''
  try {
    const raw = readFileSync(lockPath, 'utf-8').replace(/^\uFEFF/, '')
    if (!raw.trim()) return []
    let result: InstalledPackage[]
    if (base === 'package-lock.json' || base === 'npm-shrinkwrap.json') result = parseNpmLockPackages(raw)
    else if (base === 'pnpm-lock.yaml') result = parsePnpmLockPackages(raw)
    else if (base === 'yarn.lock') result = parseYarnLockPackages(raw)
    else if (base === 'bun.lock') result = parseBunLockPackages(raw)
    else return []
    if (result.length === 0 && LOCK_MARKER[base] && !LOCK_MARKER[base].test(raw)) return null
    return dedupePackages(result)
  } catch {
    return null
  }
}

function dedupePackages(list: InstalledPackage[]): InstalledPackage[] {
  const seen = new Set<string>()
  return list.filter(p => {
    const key = `${p.name}@${p.version}@${p.path ?? ''}`
    if (seen.has(key)) return false
    seen.add(key)
    return true
  })
}

/** Resolve an npm alias version ("npm:real-name@1.2.3") to its real name and version. */
function resolveNpmAlias(name: string, version: string): { name: string; version: string } {
  if (!version.startsWith('npm:')) return { name, version }
  const spec = version.slice(4)
  const at = spec.lastIndexOf('@')
  if (at <= 0) return { name, version }
  return { name: spec.slice(0, at), version: spec.slice(at + 1) }
}

function parseNpmLockPackages(raw: string): InstalledPackage[] {
  const lock = JSON.parse(raw)
  const out: InstalledPackage[] = []

  // v2/v3: "packages" keyed by install path
  if (lock.packages && typeof lock.packages === 'object') {
    for (const [key, value] of Object.entries(lock.packages)) {
      const entry = value as { name?: string; version?: string; link?: boolean; hasInstallScript?: boolean }
      if (!key || entry.link || !entry.version) continue
      const idx = key.lastIndexOf('node_modules/')
      if (idx < 0) continue // workspace source folder, not an install
      const name = entry.name ?? key.slice(idx + 'node_modules/'.length)
      out.push({ name, version: entry.version, path: key, ...(entry.hasInstallScript ? { hasInstallScript: true } : {}) })
    }
    if (out.length > 0) return out
  }

  // v1: nested "dependencies" tree
  const walk = (deps: Record<string, { version?: string; dependencies?: Record<string, unknown> }>, prefix: string): void => {
    for (const [depName, spec] of Object.entries(deps)) {
      const path = `${prefix}node_modules/${depName}`
      if (spec.version) {
        const real = resolveNpmAlias(depName, spec.version)
        out.push({ name: real.name, version: real.version, path })
      }
      if (spec.dependencies) walk(spec.dependencies as typeof deps, `${path}/`)
    }
  }
  if (lock.dependencies) walk(lock.dependencies, '')
  return out
}

function parsePnpmLockPackages(raw: string): InstalledPackage[] {
  const out: InstalledPackage[] = []
  let inSection = false
  for (const line of raw.split('\n')) {
    if (line === 'packages:' || line === 'snapshots:') {
      inSection = true
      continue
    }
    if (line.trim() === '') continue
    if (!line.startsWith(' ')) {
      inSection = false
      continue
    }
    if (!inSection) continue
    // Entry keys sit at two-space indent; deeper lines are entry fields
    if (line.startsWith('   ')) continue

    const key = line.trim().replace(/:$/, '').replace(/^'|'$/g, '').replace(/^\//, '')
    // v5: name/1.2.3   v6+: name@1.2.3(peer@x)
    const v5 = key.match(/^((?:@[^/]+\/)?[^/@]+)\/(\d[^/(]*)$/)
    if (v5) {
      out.push({ name: v5[1], version: v5[2] })
      continue
    }
    const at = key.startsWith('@') ? key.indexOf('@', 1) : key.indexOf('@')
    if (at <= 0) continue
    const name = key.slice(0, at)
    const version = key.slice(at + 1).replace(/\(.*$/, '')
    // Skip link:, file:, git and tarball specifiers — only registry semver versions
    if (!/^\d/.test(version)) continue
    out.push({ name, version })
  }
  return out
}

function parseYarnLockPackages(raw: string): InstalledPackage[] {
  const out: InstalledPackage[] = []
  let currentName: string | null = null
  for (const line of raw.split('\n')) {
    if (line.startsWith('#') || line.trim() === '') continue
    if (!line.startsWith(' ') && line.includes('@') && line.endsWith(':')) {
      currentName = extractYarnPackageName(line)
      // berry protocol entries (patch:, workspace:, portal:) duplicate or are not registry installs
      if (currentName?.includes(':')) currentName = null
      continue
    }
    if (!currentName) continue
    // classic: `  version "1.2.3"`   berry: `  version: 1.2.3`
    const m = line.match(/^\s+version:?\s+"?([^"\s]+)"?\s*$/)
    if (m) {
      if (/^\d/.test(m[1]) && !m[1].includes('use.local')) out.push({ name: currentName, version: m[1] })
      currentName = null
    }
  }
  return out
}

function parseBunLockPackages(raw: string): InstalledPackage[] {
  const out: InstalledPackage[] = []
  const lock = JSON.parse(stripJsoncComments(raw))
  if (!lock.packages || typeof lock.packages !== 'object') return out
  for (const value of Object.values(lock.packages)) {
    if (!Array.isArray(value) || typeof value[0] !== 'string') continue
    const spec = value[0]
    const version = extractBunVersion(spec)
    if (!version) continue
    const name = spec.slice(0, spec.length - version.length - 1)
    if (name) out.push({ name, version })
  }
  return out
}
