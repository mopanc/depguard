import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync, utimesSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { AdvisoryTable } from '../src/advisory-table.js'
import { slimPackage } from '../src/registry.js'
import { metadataSignals } from '../src/release-signals.js'
import type { NpmPackageData } from '../src/types.js'

describe('AdvisoryTable', () => {
  const names = ['b', 'a', '@x/y', 'a-b', 'a.b', 'ab', 'Z', 'é', '日本', 'constructor', '__proto__x']
  const table = AdvisoryTable.from(Object.fromEntries(names.map(n => [n, { incidents: [{ version: n }] }])))

  it('finds every entry, and nothing else', () => {
    for (const n of names) assert.deepEqual(table.get(n), { incidents: [{ version: n }] }, n)
    for (const n of ['', 'A', 'aa', 'a-', 'zz', '@x', '@x/yy', 'toString', 'a\tb', 'a\n']) assert.equal(table.get(n), undefined, n)
    assert.equal(table.size, names.length)
    assert.deepEqual([...table.names()].sort(), [...names].sort())
    assert.equal(AdvisoryTable.from({}).get('a'), undefined)
  })

  it('refuses a damaged file: a shorter list would read as clean', () => {
    const packed = table.pack('2026-01-01')
    assert.equal(AdvisoryTable.unpack(packed).version, '2026-01-01')
    assert.throws(() => AdvisoryTable.unpack(packed.subarray(0, packed.length - 5)))
    assert.throws(() => AdvisoryTable.unpack(AdvisoryTable.from({}).pack('2026-01-01')))
    assert.throws(() => AdvisoryTable.unpack(Buffer.from('')))
  })

  it('gives the same answer as the plain database for every package in it', () => {
    const { packages } = JSON.parse(readFileSync(join(process.cwd(), 'src', 'data', 'advisory-db.json'), 'utf8')) as { packages: Record<string, unknown> }
    const all = AdvisoryTable.from(packages)
    assert.equal(all.size, Object.keys(packages).length)
    for (const [name, entry] of Object.entries(packages)) {
      assert.equal(JSON.stringify(all.get(name)), JSON.stringify(entry))
      assert.equal(all.has(`${name}~`), `${name}~` in packages)
    }
  })
})

describe('disk cache cleanup', () => {
  it('removes files older than 24 h without opening them', () => {
    const dir = mkdtempSync(join(tmpdir(), 'depguard-cache-'))
    try {
      const old = join(dir, 'old.json'), recent = join(dir, 'new.json')
      for (const f of [old, recent]) writeFileSync(f, 'not json')
      const day = new Date(Date.now() - 25 * 3600_000)
      utimesSync(old, day, day)
      const run = spawnSync(process.execPath, ['--import', 'tsx', '-e', "import('./src/disk-cache.ts').then(m => console.log((m.cleanupDiskCache ?? m.default.cleanupDiskCache)()))"], { env: { ...process.env, DEPGUARD_CACHE_DIR: dir }, encoding: 'utf8' })
      assert.equal(run.stdout.trim(), '1', run.stderr)
      assert.ok(!existsSync(old) && existsSync(recent))
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe('slimPackage', () => {
  const script = { postinstall: 'node x.js' }
  const old = (n: number, more = {}) => ({ name: 'x', version: `1.0.${n}`, repository: { type: 'git', url: 'git+https://github.com/a/x.git' }, _npmUser: { name: 'ana', email: 'a@b.c' }, dist: { shasum: 'f', attestations: { url: 'https://r/x', provenance: { predicateType: 'p' } } }, dependencies: { a: '1' }, readme: 'long', exports: { '.': './x.js' }, ...more })
  const full = {
    name: 'x', description: 'd', 'dist-tags': { latest: '1.0.4' }, license: 'MIT', keywords: ['k'], maintainers: [{ name: 'ana', email: 'a@b.c' }], readme: 'long',
    time: { created: '2025-01-01', ...Object.fromEntries([0, 1, 2, 3, 4].map(n => [`1.0.${n}`, `2025-01-0${n + 1}`])) },
    versions: { ...Object.fromEntries([0, 1, 2, 3].map(n => [`1.0.${n}`, old(n)])), '1.0.4': old(4, { scripts: script, repository: 'github:evil/x', _npmUser: { name: 'eve' }, dist: { shasum: 'f' }, deprecated: 'no', license: 'ISC' }) },
  } as unknown as NpmPackageData
  // As it comes back from the disk cache
  const slim = JSON.parse(JSON.stringify(slimPackage(full))) as NpmPackageData

  it('keeps every warning about a release', () => {
    const signals = metadataSignals('1.0.4', full)
    assert.deepEqual(signals?.signals.map(s => s.id).sort(), ['new-install-script', 'new-publisher', 'provenance-regression', 'repository-changed'])
    assert.deepEqual(metadataSignals('1.0.4', slim), signals)
    assert.deepEqual(metadataSignals('1.0.4', slimPackage(slim)), signals)
  })

  it('keeps what the audit reads, drops the rest and shares what repeats', () => {
    const { scripts, dependencies, deprecated, license } = slim.versions['1.0.4']
    assert.deepEqual({ scripts, dependencies, deprecated, license }, { scripts: script, dependencies: { a: '1' }, deprecated: 'no', license: 'ISC' })
    for (const k of ['name', 'description', 'dist-tags', 'time', 'license', 'keywords', 'maintainers'] as const) assert.deepEqual(slim[k], full[k], k)
    assert.ok(!/readme|exports|shasum/.test(JSON.stringify(slim)))
    const { versions } = slimPackage(full)
    assert.equal(versions['1.0.0'].dependencies, versions['1.0.3'].dependencies)
  })
})
