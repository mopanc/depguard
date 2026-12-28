/**
 * Packages kept in the download caches of Yarn, pnpm and Bun. A malicious version there
 * was downloaded by this machine, and can be installed again without the network.
 *
 * Layouts checked against Yarn 1.22 and 4, pnpm 9, 10 and 11, and Bun 1.3:
 *   Yarn 1    <cache>/v6/npm-<name>-<version>-<sha1>-integrity/node_modules/<name>/package.json
 *   Yarn 2+   <cache>/<name>-npm-<version>-<hash>-<checksum>.zip
 *   pnpm 3-9  <store>/v3/files/<xx>/<hash>-index.json      { name, version, ... }
 *   pnpm 10   <store>/v10/index/<xx>/<hash>-<name>@<version>.json, same content
 *   pnpm 11   <store>/v11/index.db, SQLite, key "<integrity>\t<name>@<version>"
 *   Bun       <cache>/<name>@<version>@@@<n>/package.json
 *
 * Read only. Nothing here runs a package manager.
 */
import { closeSync, existsSync, openSync, readdirSync, readFileSync, readSync } from 'node:fs'
import { createRequire } from 'node:module'
import { homedir } from 'node:os'
import { join } from 'node:path'

export type CacheManager = 'yarn' | 'pnpm' | 'bun'
export interface CachedPackage { manager: CacheManager; name: string; version: string; path: string }
export interface CacheScan {
  packages: CachedPackage[]
  /** Caches that are there and could not be read, one line each. */
  unread: string[]
}

const list = (dir: string) => { try { return readdirSync(dir, { withFileTypes: true }) } catch { return [] } }

/** The first bytes of a file, as text. '' when it cannot be read. */
function head(path: string, bytes: number): string {
  let fd: number | undefined
  try {
    fd = openSync(path, 'r')
    const buffer = Buffer.alloc(bytes)
    return buffer.toString('utf8', 0, readSync(fd, buffer, 0, bytes, 0))
  } catch {
    return ''
  } finally {
    if (fd !== undefined) closeSync(fd)
  }
}

function manifest(path: string): { name: string; version: string } | null {
  try {
    const { name, version } = JSON.parse(readFileSync(path, 'utf8')) as { name?: unknown; version?: unknown }
    return typeof name === 'string' && typeof version === 'string' ? { name, version } : null
  } catch {
    return null
  }
}

/** Folders of a directory, going into @scope folders. */
function packageDirs(dir: string): string[] {
  return list(dir).filter(e => e.isDirectory()).flatMap(e => e.name.startsWith('@')
    ? list(join(dir, e.name)).filter(s => s.isDirectory()).map(s => join(dir, e.name, s.name))
    : [join(dir, e.name)])
}

export function readYarnClassicCache(dir: string): CachedPackage[] {
  const out: CachedPackage[] = []
  for (const layout of list(dir)) {
    if (!layout.isDirectory() || !/^v\d+$/.test(layout.name)) continue
    for (const e of list(join(dir, layout.name))) {
      if (!e.isDirectory() || !e.name.startsWith('npm-')) continue
      for (const path of packageDirs(join(dir, layout.name, e.name, 'node_modules'))) {
        const pkg = manifest(join(path, 'package.json'))
        if (pkg) out.push({ manager: 'yarn', ...pkg, path })
      }
    }
  }
  return out
}

export function readYarnModernCache(dir: string): CachedPackage[] {
  const out: CachedPackage[] = []
  for (const e of list(dir)) {
    const version = /-npm-(.+)-[0-9a-f]{10}-[0-9a-z]+\.zip$/.exec(e.name)?.[1]
    if (!e.isFile() || !version) continue
    const path = join(dir, e.name)
    // The file name writes @scope/name as @scope-name. The zip's first entries have the real one.
    const name = /node_modules\/((?:@[^/\0]+\/)?[^/@\0]+)\//.exec(head(path, 1024))?.[1]
    if (name) out.push({ manager: 'yarn', name, version, path })
  }
  return out
}

export function readBunCache(dir: string): CachedPackage[] {
  return packageDirs(dir).filter(path => /@@@\d+$/.test(path)).flatMap(path => {
    const pkg = manifest(join(path, 'package.json'))
    return pkg ? [{ manager: 'bun' as const, ...pkg, path }] : []
  })
}

/** pnpm keeps one index file per package. Name and version come first, so the rest is not read. */
function readPnpmIndexFile(path: string): CachedPackage | null {
  const m = /^\{"name":"([^"\\]+)","version":"([^"\\]+)"/.exec(head(path, 512))
  const pkg = m ? { name: m[1], version: m[2] } : manifest(path)
  return pkg ? { manager: 'pnpm', ...pkg, path } : null
}

export function readPnpmStore(dir: string): CacheScan {
  const packages: CachedPackage[] = []
  const unread: string[] = []
  for (const layout of list(dir)) {
    if (!layout.isDirectory() || !/^v\d+$/.test(layout.name)) continue
    const root = join(dir, layout.name)
    const folder = existsSync(join(root, 'index')) ? 'index' : 'files'
    for (const shard of list(join(root, folder))) {
      if (!shard.isDirectory()) continue
      for (const e of list(join(root, folder, shard.name))) {
        if (!e.name.endsWith(folder === 'index' ? '.json' : '-index.json')) continue
        const pkg = readPnpmIndexFile(join(root, folder, shard.name, e.name))
        if (pkg) packages.push(pkg)
      }
    }
    const db = join(root, 'index.db')
    if (!existsSync(db)) continue
    try {
      for (const key of sqliteKeys(db)) {
        const m = /\t((?:@[^/@\s]+\/)?[^/@\s]+)@([^\s@]+)$/.exec(key)
        if (m) packages.push({ manager: 'pnpm', name: m[1], version: m[2], path: db })
      }
    } catch (err) {
      unread.push((err as { code?: string }).code === 'ERR_UNKNOWN_BUILTIN_MODULE' || /No such built-in module|Cannot find module/.test((err as Error).message)
        ? `The pnpm store ${root} needs Node.js 22.13 or later to be read`
        : `The pnpm store ${root} could not be read`)
    }
  }
  return { packages, unread }
}

/** Node.js reads SQLite by itself since 22.5. It prints a warning about that, which says nothing to the user here. */
function sqliteKeys(path: string): string[] {
  const emit = process.emitWarning
  let sqlite: { DatabaseSync: new (path: string, options: { readOnly: boolean }) => { prepare(sql: string): { all(): unknown[] }; close(): void } }
  try {
    process.emitWarning = () => {}
    sqlite = createRequire(import.meta.url)('node:sqlite')
  } finally {
    process.emitWarning = emit
  }
  const db = new sqlite.DatabaseSync(path, { readOnly: true })
  try {
    return db.prepare('SELECT key FROM package_index').all().map(row => String((row as { key: unknown }).key))
  } finally {
    db.close()
  }
}

/** Where each manager keeps its cache when nobody moved it, plus the variables that move it. */
export function defaultCacheDirs(home = homedir(), env: NodeJS.ProcessEnv = process.env): { yarnClassic: string[]; yarnModern: string[]; pnpm: string[]; bun: string[] } {
  const set = (...paths: Array<string | undefined | false>) => [...new Set(paths.filter((p): p is string => !!p))]
  const local = env.LOCALAPPDATA ?? join(home, 'AppData', 'Local')
  const under = (base: string | undefined, ...rest: string[]) => base && join(base, ...rest)
  return {
    yarnClassic: set(env.YARN_CACHE_FOLDER, join(home, 'Library', 'Caches', 'Yarn'), under(env.XDG_CACHE_HOME, 'yarn'), join(home, '.cache', 'yarn'), join(local, 'Yarn', 'Cache')),
    yarnModern: set(env.YARN_CACHE_FOLDER, under(env.YARN_GLOBAL_FOLDER, 'cache'), join(home, '.yarn', 'berry', 'cache'), join(local, 'Yarn', 'Berry', 'cache')),
    pnpm: set(env.npm_config_store_dir, under(env.PNPM_HOME, 'store'), under(env.XDG_DATA_HOME, 'pnpm', 'store'), join(home, 'Library', 'pnpm', 'store'), join(home, '.local', 'share', 'pnpm', 'store'), join(local, 'pnpm', 'store'), join(home, '.pnpm-store')),
    bun: set(env.BUN_INSTALL_CACHE_DIR, under(env.BUN_INSTALL, 'install', 'cache'), join(home, '.bun', 'install', 'cache')),
  }
}

export function readOtherCaches(dirs = defaultCacheDirs()): CacheScan {
  const stores = dirs.pnpm.map(readPnpmStore)
  return {
    packages: [
      ...dirs.yarnClassic.flatMap(readYarnClassicCache),
      ...dirs.yarnModern.flatMap(readYarnModernCache),
      ...stores.flatMap(s => s.packages),
      ...dirs.bun.flatMap(readBunCache),
    ],
    unread: stores.flatMap(s => s.unread),
  }
}
