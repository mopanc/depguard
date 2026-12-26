// Cases modelled on public incident reports. The malicious versions themselves were
// removed from npm, so these documents are rebuilt from what the reports describe.
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { metadataSignals, codeSignal, levelOf } from '../src/release-signals.js'
import type { NpmPackageData } from '../src/types.js'

const PROV = { attestations: { url: 'x', provenance: { predicateType: 'https://slsa.dev/provenance/v1' } } }
type Opts = { repo?: string; prov?: boolean; by?: string; scripts?: Record<string, string>; at?: string }

function pkg(entries: Array<[string, Opts?]>): NpmPackageData {
  const versions: Record<string, unknown> = {}, time: Record<string, string> = {}
  entries.forEach(([v, o = {}], i) => {
    time[v] = o.at ?? new Date(Date.UTC(2025, 0, 1 + i)).toISOString()
    versions[v] = { name: 'p', version: v, _npmUser: { name: o.by ?? 'maintainer' }, dist: o.prov ? PROV : {}, scripts: o.scripts ?? {}, ...(o.repo ? { repository: { url: o.repo } } : {}) }
  })
  return { name: 'p', description: '', 'dist-tags': {}, versions, time } as unknown as NpmPackageData
}
const level = (v: string, p: NpmPackageData) => metadataSignals(v, p)?.level

describe('metadataSignals: incidents', () => {
  it('nx-style: no provenance and a new postinstall -> review', () => {
    const p = pkg([['21.1.0', { prov: true }], ['21.2.0', { prov: true }], ['21.3.0', { prov: true }], ['21.4.0', { prov: true }],
      ['21.5.0', { scripts: { postinstall: 'node telemetry.js' } }]])
    const r = metadataSignals('21.5.0', p)
    assert.equal(r?.level, 'review')
    assert.deepEqual(r?.signals.map(s => s.id).sort(), ['new-install-script', 'provenance-regression'])
  })

  it('Shai-Hulud-style: same account, only a new postinstall -> notice', () => {
    assert.equal(level('4.1.1', pkg([['4.0.0'], ['4.0.1'], ['4.1.0'], ['4.1.1', { scripts: { postinstall: 'node bundle.js' } }]])), 'notice')
  })

  it('chalk-style: nothing in the metadata (needs the code diff)', () => {
    assert.equal(level('5.6.1', pkg([['5.4.0'], ['5.5.0'], ['5.6.0'], ['5.6.1']])), 'none')
  })
})

describe('metadataSignals: honest releases', () => {
  it('one release from a laptop instead of CI -> notice, never review', () => {
    assert.equal(level('2.2.0', pkg([['2.0.0', { prov: true }], ['2.1.0', { prov: true }], ['2.1.1', { prov: true }], ['2.2.0']])), 'notice')
  })

  it('maintenance branch without provenance next to a main line with it -> none', () => {
    const p = pkg([['7.8.12'], ['7.8.13'], ['7.8.14'], ['8.1.0', { prov: true }], ['8.2.0', { prov: true }], ['8.3.0', { prov: true }], ['7.8.15']])
    assert.equal(level('7.8.15', p), 'none')
  })

  it('move to trusted publishing -> none', () => {
    assert.equal(level('1.3.0', pkg([['1.0.0'], ['1.1.0'], ['1.2.0'], ['1.3.0', { by: 'GitHub Actions', prov: true }]])), 'none')
  })

  it('nightly prereleases without provenance -> none', () => {
    const p = pkg([['7.0.0-dev.1'], ['7.0.0-dev.2'], ['7.0.0-dev.3'], ['6.9.0', { prov: true }], ['6.9.1', { prov: true }], ['6.9.2', { prov: true }], ['7.0.0-dev.4']])
    assert.equal(level('7.0.0-dev.4', p), 'none')
  })

  it('too little history -> none', () => {
    assert.equal(level('0.2.0', pkg([['0.1.0'], ['0.2.0', { scripts: { postinstall: 'x' } }]])), 'none')
  })

  it('unknown version -> null', () => {
    assert.equal(metadataSignals('9.9.9', pkg([['1.0.0']])), null)
  })
})

describe('codeSignal and levelOf', () => {
  const diff = (over: object) => ({ name: 'p', from: '1', to: '2', skipped: false, newFindings: [], injectedLines: [], filesCompared: 1, ...over })

  it('chalk-style: an injected obfuscated line is review on its own', () => {
    const sig = codeSignal(diff({ injectedLines: [{ file: 'index.js', length: 4000, preview: 'const _0x112fa8=_0x180f;' }] }))
    assert.ok(sig)
    assert.equal(levelOf([sig]), 'review')
  })

  it('a new high finding (eval in a REPL tool) is not a signal', () => {
    assert.equal(codeSignal(diff({ newFindings: [{ severity: 'high', title: 'Dynamic code execution via eval()', file: 'repl.js' }] }) as never), null)
  })

  it('a new critical finding alone is a notice, with another signal a review', () => {
    const sig = codeSignal(diff({ newFindings: [{ severity: 'critical', title: 'Serialization of entire environment', file: 'a.js' }] }) as never)
    assert.ok(sig)
    assert.equal(levelOf([sig]), 'notice')
    assert.equal(levelOf([sig, { id: 'new-install-script', fact: '' }]), 'review')
  })

  it('a skipped diff adds nothing', () => {
    assert.equal(codeSignal(diff({ skipped: true })), null)
  })
})

describe('metadataSignals: repository', () => {
  const same = { repo: 'git+https://github.com/Acme/lib.git' }
  it('another repository than the previous releases -> notice, on its own never review', () => {
    const p = pkg([['1.0.0', same], ['1.0.1', same], ['1.0.2', same], ['1.0.3', { repo: 'https://github.com/other/lib' }]])
    const r = metadataSignals('1.0.3', p)
    assert.equal(r?.level, 'notice')
    assert.match(r?.signals[0].fact ?? '', /other\/lib; the previous 3 releases said acme\/lib/)
  })

  it('the same repository written in another way is not a change', () => {
    for (const repo of ['github:acme/lib', 'acme/lib', 'git@github.com:Acme/lib.git', 'https://github.com/acme/lib/tree/main/packages/a', 'git+ssh://git@github.com/acme/lib.git#main']) {
      assert.equal(level('1.0.3', pkg([['1.0.0', same], ['1.0.1', same], ['1.0.2', same], ['1.0.3', { repo }]])), 'none', repo)
    }
  })
})
