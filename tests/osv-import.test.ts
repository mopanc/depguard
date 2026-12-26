import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { applyRecord, exactVersions, removeRecord } from '../scripts/osv-import.js'
import type { Database, OsvRecord } from '../scripts/osv-import.js'

const record = (over: Partial<OsvRecord> = {}): OsvRecord => ({
  id: 'MAL-2025-1', published: '2025-11-24T10:00:00Z', modified: '2025-11-25T10:00:00Z',
  affected: [{ package: { ecosystem: 'npm', name: 'lib' }, versions: ['1.0.1', '1.0.2'] }],
  ...over,
})
const empty = (): Database => ({ packages: {} })
const npmHas = (...versions: string[]) => new Map([['lib', new Set(versions)]])

describe('OSV import', () => {
  it('adds the exact versions npm removed', () => {
    const db = empty()
    assert.deepEqual(applyRecord(db, record(), npmHas('1.0.0', '1.0.3')), { added: ['lib@1.0.1', 'lib@1.0.2'], waiting: [] })
    assert.deepEqual(db.packages.lib.incidents, [{
      version: '= 1.0.1 || = 1.0.2', type: 'supply-chain', date: '2025-11-24', cve: 'MAL-2025-1', description: 'Malware in lib', origin: 'osv',
    }])
  })

  it('a version npm still serves waits instead of being flagged', () => {
    const db = empty()
    assert.deepEqual(applyRecord(db, record(), npmHas('1.0.0', '1.0.2')), { added: ['lib@1.0.1'], waiting: ['lib@1.0.2'] })
    assert.equal(db.packages.lib.incidents[0].version, '= 1.0.1')
    const none = empty()
    applyRecord(none, record(), npmHas('1.0.1', '1.0.2'))
    assert.deepEqual(none.packages, {})
  })

  it('leaves out whole packages, withdrawn records and other ecosystems', () => {
    const npm = { ecosystem: 'npm', name: 'lib' }
    assert.deepEqual(exactVersions(record({ affected: [{ package: npm, versions: ['1.0.1'], ranges: [{ events: [{ introduced: '0' }] }] }] })), [])
    assert.deepEqual(exactVersions(record({ affected: [{ package: npm, ranges: [{ events: [{ introduced: '0' }] }] }] })), [])
    assert.deepEqual(exactVersions(record({ withdrawn: '2025-12-01T00:00:00Z' })), [])
    assert.deepEqual(exactVersions(record({ affected: [{ package: { ecosystem: 'PyPI', name: 'lib' }, versions: ['1.0.1'] }] })), [])
    assert.deepEqual(exactVersions(record({ affected: null })), [])
  })

  it('does not repeat what another source already covers', () => {
    const db: Database = { packages: { lib: { compromised: true, severity: 'critical', incidents: [
      { version: '= 1.0.1', type: 'supply-chain', date: '2025-11-24', cve: 'GHSA-x', description: 'Malware in lib', origin: 'ghsa' }] } } }
    assert.deepEqual(applyRecord(db, record(), npmHas()).added, ['lib@1.0.2'])
    assert.equal(db.packages.lib.incidents.length, 2)
  })

  it('a record can be taken out again, without touching other sources', () => {
    const db: Database = { packages: { lib: { compromised: true, severity: 'critical', incidents: [
      { version: '= 0.9.0', type: 'supply-chain', date: '2025-01-01', cve: 'GHSA-x', description: 'Malware in lib', origin: 'ghsa' }] } } }
    applyRecord(db, record(), npmHas())
    removeRecord(db, 'MAL-2025-1')
    assert.deepEqual(db.packages.lib.incidents.map(i => i.cve), ['GHSA-x'])
    const only = empty()
    applyRecord(only, record(), npmHas())
    removeRecord(only, 'MAL-2025-1', ['lib'])
    assert.deepEqual(only.packages, {})
  })

  it('refuses to decide without an answer from npm', () => {
    assert.throws(() => applyRecord(empty(), record(), new Map()))
  })
})
