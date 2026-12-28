import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { dirname, join } from 'node:path'
import { tmpdir } from 'node:os'
import { defaultCacheDirs, readBunCache, readPnpmStore, readYarnClassicCache, readYarnModernCache } from '../src/caches.js'
import { scanExposure } from '../src/exposure.js'

function withDir(body: (dir: string) => void) {
  const dir = mkdtempSync(join(tmpdir(), 'depguard-caches-'))
  try { body(dir) } finally { rmSync(dir, { recursive: true, force: true }) }
}
function put(dir: string, file: string, content: string | Buffer) {
  mkdirSync(dirname(join(dir, file)), { recursive: true })
  writeFileSync(join(dir, file), content)
}
const pkg = (name: string, version: string) => JSON.stringify({ name, version })
const specs = (list: Array<{ name: string; version: string }>) => list.map(p => `${p.name}@${p.version}`).sort()
const none = { yarnClassic: [], yarnModern: [], pnpm: [], bun: [] }

/** The start of a zip as Yarn writes it: one entry per folder, names in plain text. */
function zip(name: string): Buffer {
  const entry = (path: string) => {
    const header = Buffer.alloc(30)
    header.writeUInt32LE(0x04034b50, 0)
    header.writeUInt16LE(path.length, 26)
    return Buffer.concat([header, Buffer.from(path)])
  }
  return Buffer.concat(['node_modules/', `node_modules/${name}/`, `node_modules/${name}/package.json`].map(entry))
}

const sqlite = (() => { try { return createRequire(import.meta.url)('node:sqlite') } catch { return null } })()
function pnpm11(dir: string, keys: string[]) {
  mkdirSync(join(dir, 'v11'), { recursive: true })
  const db = new sqlite.DatabaseSync(join(dir, 'v11', 'index.db'))
  db.exec('CREATE TABLE package_index (key TEXT PRIMARY KEY, data BLOB NOT NULL) WITHOUT ROWID')
  for (const key of keys) db.prepare('INSERT INTO package_index VALUES (?, ?)').run(key, Buffer.from('x'))
  db.close()
}

describe('download caches of other package managers', () => {
  it('Yarn 1', () => withDir(dir => {
    put(dir, 'v6/npm-event-stream-3.3.6-abc-integrity/node_modules/event-stream/package.json', pkg('event-stream', '3.3.6'))
    put(dir, 'v6/npm-@types-ms-2.1.0-abc-integrity/node_modules/@types/ms/package.json', pkg('@types/ms', '2.1.0'))
    assert.deepEqual(specs(readYarnClassicCache(dir)), ['@types/ms@2.1.0', 'event-stream@3.3.6'])
  }))

  it('Yarn 2 and later, with the scope read from inside the zip', () => withDir(dir => {
    put(dir, 'event-stream-npm-3.3.6-0123456789-10c0.zip', zip('event-stream'))
    put(dir, '@my-org-some-pkg-npm-1.0.0-beta.1-0123456789-8.zip', zip('@my-org/some-pkg'))
    put(dir, 'not-a-package.zip', 'x')
    assert.deepEqual(specs(readYarnModernCache(dir)), ['@my-org/some-pkg@1.0.0-beta.1', 'event-stream@3.3.6'])
  }))

  it('pnpm 9 and 10', () => withDir(dir => {
    const index = (name: string, version: string) => JSON.stringify({ name, version, requiresBuild: false, files: { 'a.js': { size: 1 } } })
    put(dir, 'v3/files/5a/0123-index.json', index('event-stream', '3.3.6'))
    put(dir, 'v3/files/5a/0123', 'the content of some file')
    put(dir, 'v10/index/5a/0123-@types+ms@2.1.0.json', index('@types/ms', '2.1.0'))
    put(dir, 'v10/files/5a/0456', 'the content of some file')
    assert.deepEqual(specs(readPnpmStore(dir).packages), ['@types/ms@2.1.0', 'event-stream@3.3.6'])
  }))

  it('pnpm 11', { skip: sqlite ? false : 'this Node.js has no node:sqlite' }, () => withDir(dir => {
    pnpm11(dir, ['sha512-abc==\tevent-stream@3.3.6', 'sha512-def==\t@types/ms@2.1.0'])
    assert.deepEqual(readPnpmStore(dir).unread, [])
    assert.deepEqual(specs(readPnpmStore(dir).packages), ['@types/ms@2.1.0', 'event-stream@3.3.6'])
  }))

  it('a pnpm 11 store that cannot be read makes the scan incomplete, not clean', () => withDir(dir => {
    put(dir, 'store/v11/index.db', 'this is not a database')
    const r = scanExposure({ roots: [join(dir, 'empty')], includeGlobal: false, cacheDir: dir, otherCaches: { ...none, pnpm: [join(dir, 'store')] } })
    assert.match(r.incomplete?.join() ?? '', /pnpm store/)
  }))

  it('Bun', () => withDir(dir => {
    put(dir, 'event-stream@3.3.6@@@1/package.json', pkg('event-stream', '3.3.6'))
    put(dir, '@types/ms@2.1.0@@@1/package.json', pkg('@types/ms', '2.1.0'))
    put(dir, '11e2af7323ef853b.npm', 'x')
    assert.deepEqual(specs(readBunCache(dir)), ['@types/ms@2.1.0', 'event-stream@3.3.6'])
  }))

  it('a malicious copy in a cache is reported, with the command that clears it', () => withDir(dir => {
    put(dir, 'bun/event-stream@3.3.6@@@1/package.json', pkg('event-stream', '3.3.6'))
    const r = scanExposure({ roots: [join(dir, 'empty')], includeGlobal: false, cacheDir: dir, otherCaches: { ...none, bun: [join(dir, 'bun')] }, home: dir })
    assert.equal(r.findings[0].locations[0].kind, 'bun-cache')
    assert.match(r.nextSteps.join('\n'), /bun pm cache rm/)
    assert.match(r.nextSteps[0], /installed or downloaded on this machine/)
  }))

  it('looks in the folders the variables point to', () => {
    const d = defaultCacheDirs('/home/x', { YARN_CACHE_FOLDER: '/y', PNPM_HOME: '/p', BUN_INSTALL_CACHE_DIR: '/b' })
    assert.ok(d.yarnClassic.includes('/y') && d.yarnModern.includes('/y') && d.pnpm.includes(join('/p', 'store')) && d.bun.includes('/b'))
  })
})

describe('projects without a lock file', () => {
  const scan = (dir: string) => scanExposure({ roots: [dir], includeGlobal: false, includeCache: false, home: dir })

  it('reads what is installed, pnpm copies included', () => withDir(dir => {
    put(dir, 'app/node_modules/event-stream/package.json', pkg('event-stream', '3.3.6'))
    put(dir, 'other/node_modules/.pnpm/ua-parser-js@0.7.29/node_modules/ua-parser-js/package.json', pkg('ua-parser-js', '0.7.29'))
    const r = scan(dir)
    assert.deepEqual(specs(r.findings), ['event-stream@3.3.6', 'ua-parser-js@0.7.29'])
    assert.equal(r.findings[0].locations[0].kind, 'installed')
    assert.equal(r.stats.installedFolders, 2)
  }))

  it('leaves the folders of a monorepo to the lock file at the top', () => withDir(dir => {
    put(dir, 'package-lock.json', JSON.stringify({ lockfileVersion: 3, packages: { '': {} } }))
    put(dir, 'packages/a/node_modules/x/package.json', pkg('x', '1.0.0'))
    assert.equal(scan(dir).stats.installedFolders, 0)
  }))

  it("Bun's binary lock file: reads what is installed, or says it could not check", () => withDir(dir => {
    put(dir, 'bun.lockb', 'binary')
    assert.deepEqual(scan(dir).unreadableLockfiles, [join(dir, 'bun.lockb')])
    put(dir, 'node_modules/x/package.json', pkg('x', '1.0.0'))
    assert.equal(scan(dir).incomplete, undefined)
  }))
})
