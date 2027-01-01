import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, truncateSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

const dir = mkdtempSync(join(tmpdir(), 'depguard-one-copy-'))
process.env.DEPGUARD_CACHE_DIR = join(dir, 'cache')
const { onceForAll } = await import('../src/code-store.js')
const { AdvisoryTable } = await import('../src/advisory-table.js')
after(() => rmSync(dir, { recursive: true, force: true }))

describe('onceForAll', () => {
  const counted = (result: { skipped: boolean; skipReason?: string }) => {
    const run = { times: 0, work: async () => { run.times++; return result } }
    return run
  }

  it('does the work once for the same version, and again when anything it depends on changes', async () => {
    const run = counted({ skipped: false })
    for (let i = 0; i < 3; i++) assert.deepEqual(await onceForAll(['analysis', 'a', '1.0.0', 'text', ['k']], globalThis.fetch, run.work), { skipped: false })
    assert.equal(run.times, 1)
    for (const parts of [['diff', 'a', '1.0.0', 'text', ['k']], ['analysis', 'a', '1.0.1', 'text', ['k']], ['analysis', 'a', '1.0.0', 'other', ['k']], ['analysis', 'a', '1.0.0', 'text', []]]) await onceForAll(parts, globalThis.fetch, run.work)
    assert.equal(run.times, 5)
  })

  it('never keeps a failure: the next agent looks again', async () => {
    const failed = counted({ skipped: true, skipReason: 'Could not download tarball (HTTP 503)' })
    for (let i = 0; i < 2; i++) await onceForAll(['failed'], globalThis.fetch, failed.work)
    assert.equal(failed.times, 2)
    const large = counted({ skipped: true, skipReason: 'Package too large for code analysis (9KB > 1KB limit)' })
    for (let i = 0; i < 2; i++) await onceForAll(['large'], globalThis.fetch, large.work)
    assert.equal(large.times, 1)
  })

  it('does not share what another fetcher answered', async () => {
    const run = counted({ skipped: false })
    for (let i = 0; i < 2; i++) await onceForAll(['mine'], async () => new Response(''), run.work)
    assert.equal(run.times, 2)
  })
})

describe('AdvisoryTable in its file', () => {
  const packages = Object.fromEntries(Array.from({ length: 300 }, (_, i) => [`pkg-${i}-ção`, { incidents: [{ version: String(i), description: 'x'.repeat(i % 7 === 0 ? 5000 : i) }] }]))
  const table = AdvisoryTable.from(packages)
  const path = join(dir, 'list.packed')
  writeFileSync(path, table.pack('2027-01-01'))

  it('finds every package, with lines longer than one read, and nothing else', () => {
    const open = AdvisoryTable.open(path)
    assert.equal(open.version, '2027-01-01')
    for (const name of Object.keys(packages)) {
      assert.deepEqual(open.table.get(name), packages[name])
      for (const near of [`${name}x`, name.slice(0, -1), ` ${name}`]) assert.equal(open.table.has(near), false, near)
    }
    assert.deepEqual([...open.table.names()].sort(), Object.keys(packages).sort())
  })

  it('refuses a cut file, and fails instead of saying "not there" when it is cut while open', () => {
    const open = AdvisoryTable.open(path).table
    truncateSync(path, 2000)
    assert.throws(() => AdvisoryTable.open(path))
    assert.throws(() => open.has('pkg-299-ção'))
  })
})
