/**
 * Exposure scan — answers "was this machine hit?" after a supply-chain incident.
 *
 * Where install-time tools (npm min-release-age, pnpm/yarn cooldowns, guard)
 * stop a bad version from coming in, this looks at what is ALREADY here:
 *
 *   1. every lock file under the given roots (all copies, nested included)
 *   2. globally installed packages (npm root -g)
 *   3. the npm download cache (~/.npm/_cacache) — proves a tarball was fetched
 *      on this machine even if the project that pulled it is gone
 *
 * Each (name, version) pair is checked with getCompromisedIncidents, the
 * version-aware, exception-aware path. A package is only reported when its
 * exact installed version falls inside a known-malicious range
 * (policy `depguard-false-positive-aversion-policy`).
 *
 * Zero dependencies — only Node.js built-ins.
 */

import { readdirSync, readFileSync, existsSync, realpathSync, statSync } from 'node:fs'
import { join, resolve, dirname } from 'node:path'
import { homedir } from 'node:os'
import { execFileSync } from 'node:child_process'
import { defaultCacheDirs, readOtherCaches } from './caches.js'
import { readLockfilePackages, LOCKFILE_NAMES } from './lockfile.js'
import { getCompromisedIncidents, getDBVersion, getDBSize, isDatabaseLoaded, DATABASE_MISSING } from './advisory-db.js'
import type { Incident } from './advisory-db.js'
import { analyzeReach } from './reach.js'
import type { PackageReach } from './reach.js'
import { rotationSteps } from './reach-text.js'
import { accountCredentials } from './secrets.js'
import type { EnvSecret } from './secrets.js'

/** `installed`: a node_modules folder with no lock file. The caches hold downloaded copies. */
export type ExposureLocationKind = 'lockfile' | 'installed' | 'global' | 'npm-cache' | 'yarn-cache' | 'pnpm-cache' | 'bun-cache'

export interface ExposureLocation {
  kind: ExposureLocationKind
  /** Lock file, global package directory, or cache index file */
  path: string
  /** npm lock files: install path inside the project (node_modules/a/node_modules/b) */
  installPath?: string
  /**
   * true  = this exact version is present in node_modules on disk
   * false = recorded in the lock file but not installed on disk
   * absent = could not tell (pnpm store, yarn PnP, nested non-npm copies)
   */
  onDisk?: boolean
  /** The lock file records that this version declares install scripts */
  hasInstallScript?: boolean
  /** npm-cache: when the tarball was downloaded (ISO 8601) */
  downloadedAt?: string
  /**
   * When this copy's folder was created (ISO 8601). A reinstall or a copy of the project
   * creates it again, so the version may have been here earlier, never later.
   */
  onDiskSince?: string
  /** Malicious versions only: where an import path was found in this project. [] = none found. */
  runsIn?: PackageReach['runsIn']
}

export interface ExposureFinding {
  name: string
  version: string
  incidents: Array<Pick<Incident, 'cve' | 'date' | 'description' | 'type'> & { origin: string }>
  locations: ExposureLocation[]
}

export interface ExposureReport {
  scannedAt: string
  dbVersion: string
  dbSize: number
  roots: string[]
  stats: {
    lockfiles: number
    globalPackages: number
    cacheEntries: number
    packagesChecked: number
    unreadableDirs: number
    /** node_modules folders read because their project has no lock file. */
    installedFolders?: number
  }
  exposed: boolean
  /** Why the answer is not complete, one line each. Present only when something that should be checked was not. */
  incomplete?: string[]
  /** Lock files that could not be read: damaged, or not readable by this user. */
  unreadableLockfiles?: string[]
  findings: ExposureFinding[]
  nextSteps: string[]
  note: string
}

export interface ExposureOptions {
  /** Directories to search for lock files. Default: the user's home directory. */
  roots?: string[]
  /** Maximum directory depth below each root. Default 8. */
  maxDepth?: number
  /** Scan globally installed npm packages. Default true. */
  includeGlobal?: boolean
  /** Global node_modules directories. Default: `npm root -g`. */
  globalRoots?: string[]
  /** Scan the download caches of npm, Yarn, pnpm and Bun. Default true. */
  includeCache?: boolean
  /** npm cache directory (the one containing _cacache). Default: $npm_config_cache or ~/.npm */
  cacheDir?: string
  /** Caches of Yarn, pnpm and Bun. Default: their usual places, unless `cacheDir` is given. */
  otherCaches?: ReturnType<typeof defaultCacheDirs>
  /** Home folder, for credential files. Tests pass a temporary one. */
  home?: string
  /** Put the names of .env variables in the next steps. Off for answers that go to an AI model. Default true. */
  secretNames?: boolean
}

/**
 * Directories never descended into while looking for lock files: dependency
 * trees (lock files there belong to packages, not projects), VCS metadata,
 * caches, and OS folders that are large and never hold projects.
 */
const SKIP_DIRS = new Set([
  'node_modules', '.git', '.hg', '.svn',
  '.npm', '.pnpm-store', '.yarn', '.cache', '.bun',
  '.cargo', '.rustup', '.gradle', '.m2', '.docker', '.Trash', '.nvm', '.volta',
  'Library', 'Applications', 'Pictures', 'Movies', 'Music',
  'AppData', 'Windows', 'Program Files', 'Program Files (x86)',
])

const DEFAULT_MAX_DEPTH = 8

export function scanExposure(options: ExposureOptions = {}): ExposureReport {
  const roots = (options.roots && options.roots.length > 0 ? options.roots : [homedir()]).map(r => resolve(r))
  const maxDepth = options.maxDepth ?? DEFAULT_MAX_DEPTH

  // name@version → locations
  const seen = new Map<string, { name: string; version: string; locations: ExposureLocation[] }>()
  const record = (name: string, version: string, location: ExposureLocation): void => {
    const key = `${name}@${version}`
    let entry = seen.get(key)
    if (!entry) {
      entry = { name, version, locations: [] }
      seen.set(key, entry)
    }
    entry.locations.push(location)
  }

  const stats = { lockfiles: 0, globalPackages: 0, cacheEntries: 0, packagesChecked: 0, unreadableDirs: 0, installedFolders: 0 }

  const unreadableLockfiles: string[] = []

  // 1. Lock files
  const { lockfiles, bare } = findProjects(roots, maxDepth, stats)
  for (const lockPath of lockfiles) {
    const packages = readLockfilePackages(lockPath)
    if (packages === null) { unreadableLockfiles.push(lockPath); continue }
    stats.lockfiles++
    const projectDir = dirname(lockPath)
    for (const pkg of packages) {
      record(pkg.name, pkg.version, {
        kind: 'lockfile',
        path: lockPath,
        ...(pkg.path ? { installPath: pkg.path } : {}),
        ...onDiskState(projectDir, pkg.name, pkg.version, pkg.path),
        ...(pkg.hasInstallScript ? { hasInstallScript: true } : {}),
      })
    }
  }

  // Installed packages of projects that have no lock file depguard can read
  const visitedBare = new Set<string>()
  for (const { dir, binaryLock } of bare) {
    const modules = join(dir, 'node_modules')
    if (!existsSync(modules)) {
      if (binaryLock) unreadableLockfiles.push(binaryLock)
      continue
    }
    stats.installedFolders++
    for (const root of [modules, ...pnpmCopies(modules)]) {
      for (const pkg of walkNodeModules(root, visitedBare)) record(pkg.name, pkg.version, { kind: 'installed', path: pkg.dir, onDisk: true })
    }
  }

  // 2. Global installs
  if (options.includeGlobal !== false) {
    const visited = new Set<string>()
    for (const root of options.globalRoots ?? defaultGlobalRoots()) {
      for (const pkg of walkNodeModules(root, visited)) {
        stats.globalPackages++
        record(pkg.name, pkg.version, { kind: 'global', path: pkg.dir, onDisk: true })
      }
    }
  }

  // 3. Download caches
  const unreadCaches: string[] = []
  if (options.includeCache !== false) {
    const cacheDir = options.cacheDir ?? defaultNpmCacheDir()
    for (const entry of readNpmCacheTarballs(cacheDir)) {
      stats.cacheEntries++
      record(entry.name, entry.version, {
        kind: 'npm-cache',
        path: entry.indexFile,
        ...(entry.downloadedAt ? { downloadedAt: entry.downloadedAt } : {}),
      })
    }
    // A caller that names the npm cache is asking about that one only
    if (options.otherCaches || !options.cacheDir) {
      const others = readOtherCaches(options.otherCaches ?? defaultCacheDirs(options.home))
      unreadCaches.push(...others.unread)
      for (const pkg of others.packages) {
        stats.cacheEntries++
        record(pkg.name, pkg.version, { kind: `${pkg.manager}-cache`, path: pkg.path })
      }
    }
  }

  stats.packagesChecked = seen.size

  const findings: ExposureFinding[] = []
  for (const { name, version, locations } of seen.values()) {
    const incidents = getCompromisedIncidents(name, version)
    if (incidents.length === 0) continue
    findings.push({
      name,
      version,
      incidents: incidents.map(i => ({
        cve: i.cve,
        date: i.date,
        description: i.description,
        type: i.type,
        origin: i.origin ?? 'curated',
      })),
      locations,
    })
  }
  findings.sort((a, b) => a.name.localeCompare(b.name) || a.version.localeCompare(b.version))

  const secrets = findings.length > 0 ? describeReach(findings) : []
  const shipped = findings.some(f => f.locations.some(l => l.runsIn?.some(x => x.context === 'browser')))

  const dbVersion = getDBVersion()
  const incomplete = [
    ...(isDatabaseLoaded() ? [] : [DATABASE_MISSING]),
    ...(unreadableLockfiles.length ? [`${unreadableLockfiles.length} lock file${unreadableLockfiles.length === 1 ? '' : 's'} could not be read, so the packages listed there were not checked`] : []),
    ...unreadCaches,
  ]
  return {
    scannedAt: new Date().toISOString(),
    dbVersion,
    dbSize: getDBSize(),
    roots,
    stats,
    exposed: findings.length > 0,
    ...(incomplete.length ? { incomplete } : {}),
    ...(unreadableLockfiles.length ? { unreadableLockfiles } : {}),
    findings,
    nextSteps: findings.length > 0 ? remediationSteps(findings, rotationSteps(accountCredentials(options.home ?? homedir()), secrets, options.secretNames !== false), shipped) : [],
    note:
      `Matches exact installed versions against ${getDBSize()} known-malicious npm packages ` +
      `(advisory DB ${dbVersion}).${incomplete.length ? ' This scan is incomplete, not clean: see `incomplete`.' : ''} A clean result means no KNOWN malicious version was found; ` +
      'it cannot detect malware that has not been reported yet.',
  }
}

interface Projects {
  lockfiles: string[]
  /** Folders with installed packages, or Bun's old binary lock file, and no lock file that can be read here or above. */
  bare: Array<{ dir: string; binaryLock?: string }>
}

/** Find projects under the roots, without following symlinks or entering dependency trees. */
function findProjects(roots: string[], maxDepth: number, stats: { unreadableDirs: number }): Projects {
  const bare: Projects['bare'] = []
  const found: string[] = []
  const visited = new Set<string>()
  const lockNames = new Set<string>(LOCKFILE_NAMES)

  const walk = (dir: string, depth: number, locked: boolean): void => {
    let real: string
    try {
      real = realpathSync(dir)
    } catch {
      stats.unreadableDirs++
      return
    }
    if (visited.has(real)) return
    visited.add(real)

    let entries
    try {
      entries = readdirSync(dir, { withFileTypes: true })
    } catch {
      stats.unreadableDirs++
      return
    }

    for (const e of entries) {
      if (e.isFile() && lockNames.has(e.name)) found.push(join(dir, e.name))
    }
    // In a monorepo the lock file at the top covers the folders below
    const covered = locked || entries.some(e => e.isFile() && lockNames.has(e.name))
    const binaryLock = entries.some(e => e.isFile() && e.name === 'bun.lockb') ? join(dir, 'bun.lockb') : undefined
    if (!covered && (binaryLock || entries.some(e => e.isDirectory() && e.name === 'node_modules'))) bare.push({ dir, ...(binaryLock ? { binaryLock } : {}) })
    if (depth >= maxDepth) return
    for (const e of entries) {
      if (!e.isDirectory() || e.isSymbolicLink() || SKIP_DIRS.has(e.name)) continue
      walk(join(dir, e.name), depth + 1, covered)
    }
  }

  for (const root of roots) {
    if (existsSync(root)) walk(root, 0, false)
  }
  return { lockfiles: found.sort(), bare }
}

/** Read a package.json version, or null if absent or unreadable. */
function readPackageVersion(pkgDir: string): { name?: string; version?: string } | null {
  try {
    return JSON.parse(readFileSync(join(pkgDir, 'package.json'), 'utf-8'))
  } catch {
    return null
  }
}

/**
 * Is this exact version present in the project's node_modules?
 * npm lock files give the exact install path; for other formats only the
 * hoisted top-level copy can be checked, and a mismatch there proves nothing.
 */
function onDiskState(projectDir: string, name: string, version: string, installPath?: string): { onDisk?: boolean } {
  if (installPath) {
    const pkg = readPackageVersion(join(projectDir, installPath))
    return { onDisk: pkg?.version === version }
  }
  const pkg = readPackageVersion(join(projectDir, 'node_modules', name))
  return pkg?.version === version ? { onDisk: true } : {}
}

function defaultGlobalRoots(): string[] {
  const roots = otherGlobalRoots(homedir())
  try {
    const root = execFileSync('npm', ['root', '-g'], { encoding: 'utf-8', timeout: 10_000, stdio: ['ignore', 'pipe', 'ignore'] }).trim()
    if (root && existsSync(root)) roots.unshift(root)
  } catch { /* npm is not installed: the others are still read */ }
  return roots
}

/** pnpm links the packages asked for, and keeps every real copy in .pnpm/<name>/node_modules. */
function pnpmCopies(modules: string): string[] {
  try { return readdirSync(join(modules, '.pnpm')).map(entry => join(modules, '.pnpm', entry, 'node_modules')) } catch { return [] }
}

/** Where Yarn 1, Bun and pnpm keep global installs, at their default locations. */
export function otherGlobalRoots(home: string): string[] {
  const roots = [
    join(home, '.config', 'yarn', 'global', 'node_modules'),
    join(home, 'AppData', 'Local', 'Yarn', 'Data', 'global', 'node_modules'),
    join(home, '.bun', 'install', 'global', 'node_modules'),
  ]
  for (const base of [join(home, 'Library', 'pnpm', 'global'), join(home, '.local', 'share', 'pnpm', 'global'), join(home, 'AppData', 'Local', 'pnpm', 'global')]) {
    let layouts: string[] = []
    try { layouts = readdirSync(base) } catch { continue }
    for (const layout of layouts) {
      const modules = join(base, layout, 'node_modules')
      roots.push(modules, ...pnpmCopies(modules))
    }
  }
  return roots.filter(r => existsSync(r))
}

/** Every package (name, version) in a node_modules tree, nested copies included. */
export function walkNodeModules(root: string, visited = new Set<string>()): Array<{ name: string; version: string; dir: string }> {
  const out: Array<{ name: string; version: string; dir: string }> = []

  const visitPackage = (dir: string, depth: number): void => {
    let real: string
    try {
      real = realpathSync(dir)
    } catch {
      return
    }
    if (visited.has(real) || depth > 32) return
    visited.add(real)
    const pkg = readPackageVersion(dir)
    if (pkg?.name && pkg.version) out.push({ name: pkg.name, version: pkg.version, dir })
    const nested = join(dir, 'node_modules')
    if (existsSync(nested)) visitTree(nested, depth + 1)
  }

  const visitTree = (nodeModules: string, depth: number): void => {
    let entries
    try {
      entries = readdirSync(nodeModules, { withFileTypes: true })
    } catch {
      return
    }
    for (const e of entries) {
      if (e.name.startsWith('.')) continue
      const full = join(nodeModules, e.name)
      if (e.name.startsWith('@')) {
        let scoped
        try {
          scoped = readdirSync(full, { withFileTypes: true })
        } catch {
          continue
        }
        for (const s of scoped) visitPackage(join(full, s.name), depth)
      } else {
        visitPackage(full, depth)
      }
    }
  }

  if (existsSync(root)) visitTree(root, 0)
  return out
}

function defaultNpmCacheDir(): string {
  return process.env.npm_config_cache || join(homedir(), '.npm')
}

const TARBALL_KEY = /^make-fetch-happen:request-cache:(https?:\/\/[^\s]+\.tgz)$/

/**
 * Tarballs recorded in the npm cache index (cacache index-v5). Each index line
 * is "<hash>\t<json>" where json.key holds the tarball URL and json.time the
 * download time. Only registry-style tarball URLs are understood.
 */
export function readNpmCacheTarballs(cacheDir: string): Array<{ name: string; version: string; downloadedAt?: string; indexFile: string }> {
  const out: Array<{ name: string; version: string; downloadedAt?: string; indexFile: string }> = []
  const indexDir = join(cacheDir, '_cacache', 'index-v5')
  if (!existsSync(indexDir)) return out

  const files: string[] = []
  const collect = (dir: string, depth: number): void => {
    let entries
    try {
      entries = readdirSync(dir, { withFileTypes: true })
    } catch {
      return
    }
    for (const e of entries) {
      const full = join(dir, e.name)
      if (e.isDirectory() && depth < 4) collect(full, depth + 1)
      else if (e.isFile()) files.push(full)
    }
  }
  collect(indexDir, 0)

  for (const file of files) {
    let raw: string
    try {
      if (statSync(file).size > 5_000_000) continue
      raw = readFileSync(file, 'utf-8')
    } catch {
      continue
    }
    for (const line of raw.split('\n')) {
      const tab = line.indexOf('\t')
      if (tab < 0) continue
      let entry: { key?: string; time?: number }
      try {
        entry = JSON.parse(line.slice(tab + 1))
      } catch {
        continue
      }
      const m = entry.key?.match(TARBALL_KEY)
      if (!m) continue
      const parsed = parseTarballUrl(m[1])
      if (!parsed) continue
      out.push({
        ...parsed,
        ...(typeof entry.time === 'number' ? { downloadedAt: new Date(entry.time).toISOString() } : {}),
        indexFile: file,
      })
    }
  }
  return out
}

/**
 * "https://registry.npmjs.org/@scope/pkg/-/pkg-1.2.3.tgz" → { name: "@scope/pkg", version: "1.2.3" }
 * Also handles private registries mounted under a path prefix
 * ("https://host/api/npm/remote/debug/-/debug-4.4.2.tgz").
 * Returns null for anything that does not follow the registry layout.
 */
export function parseTarballUrl(url: string): { name: string; version: string } | null {
  let path: string
  try {
    path = decodeURIComponent(new URL(url).pathname)
  } catch {
    return null
  }
  const sep = path.lastIndexOf('/-/')
  if (sep < 0) return null
  const segments = path.slice(1, sep).split('/').filter(Boolean)
  if (segments.length === 0) return null
  const scoped = segments.length >= 2 && segments[segments.length - 2].startsWith('@')
  const name = scoped ? segments.slice(-2).join('/') : segments[segments.length - 1]
  const base = scoped ? segments[segments.length - 1] : name

  const file = path.slice(sep + 3)
  if (!file.startsWith(`${base}-`) || !file.endsWith('.tgz')) return null
  const version = file.slice(base.length + 1, -'.tgz'.length)
  if (!/^\d+\.\d+\.\d+/.test(version)) return null
  return { name, version }
}

/**
 * For each project with a malicious version: when it arrived and where it could run.
 * Returns the names of the secrets in those projects. A project that cannot be read keeps
 * its finding without these details: they add to the alarm, they never remove it.
 */
function describeReach(findings: ExposureFinding[]): EnvSecret[] {
  const secrets = new Map<string, EnvSecret[]>()
  for (const f of findings) {
    // A project can have many copies of one package, and the answer is the same for all
    const done = new Map<string, ReturnType<typeof analyzeReach>>()
    for (const l of f.locations) {
      if (l.kind.endsWith('-cache')) continue
      const projectDir = dirname(l.path)
      const pkgDir = l.kind === 'global' ? l.path : join(projectDir, l.installPath ?? join('node_modules', f.name))
      if (l.onDisk) {
        try {
          const created = statSync(pkgDir).birthtimeMs
          if (created > 0) l.onDiskSince = new Date(created).toISOString()
        } catch { /* no date is better than a wrong one */ }
      }
      if (l.kind !== 'lockfile') continue
      try {
        const r = done.get(projectDir) ?? analyzeReach(projectDir, { package: f.name })
        done.set(projectDir, r)
        secrets.set(projectDir, r.secrets)
        if (r.source === 'none') continue
        const matches = r.query?.matches ?? []
        const exact = matches.filter(m => m.version === f.version)
        const runsIn: PackageReach['runsIn'] = []
        for (const m of exact.length ? exact : matches) for (const x of m.runsIn) if (!runsIn.some(y => y.context === x.context)) runsIn.push(x)
        l.runsIn = runsIn
      } catch { /* keep the finding as it is */ }
    }
  }
  return [...secrets.values()].flat()
}

function remediationSteps(findings: ExposureFinding[], rotate: string[], shipped: boolean): string[] {
  const ranHere = findings.some(f => f.locations.some(l => l.onDisk === true || l.kind !== 'lockfile'))
  const onDiskUnknown = findings.some(f => f.locations.some(l => l.kind === 'lockfile' && l.onDisk === undefined))

  const kinds = new Set(findings.flatMap(f => f.locations.map(l => l.kind)))
  const clean = [
    ...(kinds.has('yarn-cache') ? ['yarn cache clean'] : []),
    ...(kinds.has('pnpm-cache') ? ['pnpm store prune'] : []),
    ...(kinds.has('bun-cache') ? ['bun pm cache rm'] : []),
    'npm cache clean --force',
  ]
  const cleanup = [
    'In each affected project: upgrade or pin the package to a version outside the malicious range, delete node_modules, and reinstall with `npm ci --ignore-scripts` (or your package manager\'s equivalent); review before re-enabling scripts.',
    'If CI or another machine installed from these lock files, treat that environment as compromised and rotate its secrets.',
  ]

  if (!ranHere && !onDiskUnknown) {
    return [
      'The malicious version is recorded in lock files but was not found installed on disk, in global packages, or in a download cache, so it does not appear to have run on this machine. Do not run an install until the lock files are fixed.',
      ...cleanup,
    ]
  }

  return [
    ranHere
      ? 'A malicious version was installed or downloaded on this machine. Treat the machine as compromised.'
      : 'A malicious version is in lock files and could not be confirmed absent from disk (pnpm/yarn layouts). Assume it was installed and treat the machine as compromised.',
    'Disconnect this machine from the network before revoking anything, and do the next steps from a different, clean device. Some npm worms leave a process running that erases the home folder when a stolen token is revoked.',
    ...rotate,
    'Rotate every credential reachable from this machine, also those not listed here: npm tokens (`npm token list`, then revoke), GitHub tokens and SSH keys, cloud credentials, secrets in the .env files of every project here, and what was exported in your shell.',
    ...(shipped ? ['The malicious version could have shipped to the browsers of your users. Publish a clean build, clear the CDN cache, and check which pages were live with it.'] : []),
    'Check your GitHub account for repositories, workflows, deploy keys or OAuth apps you did not create, and review recent npm publishes of packages you maintain.',
    ...cleanup,
    `Clear the download cache so the malicious copy cannot be installed again: ${clean.map(c => `\`${c}\``).join(', ')}.`,
  ]
}
