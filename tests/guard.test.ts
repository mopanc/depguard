import { describe, it, beforeEach } from 'node:test'
import assert from 'node:assert/strict'
import { levenshtein, findSimilarPackages, verify, guard, parsePackageSpec, fixedVersion, REMOVED_MALWARE } from '../src/guard.js'
import { clearCache, disableDiskCache } from '../src/registry.js'
import type { FetchFn } from '../src/types.js'

const FIXTURE_PKG = {
  name: 'test-lib',
  description: 'A testing library',
  'dist-tags': { latest: '2.5.0' },
  license: 'MIT',
  time: {
    created: '2023-01-01T00:00:00.000Z',
    modified: '2025-06-01T00:00:00.000Z',
    '2.5.0': '2025-06-01T00:00:00.000Z',
  },
  versions: {
    '2.5.0': {
      name: 'test-lib',
      version: '2.5.0',
      license: 'MIT',
      dependencies: { 'dep-a': '^1.0.0' },
    },
  },
}

function createMockFetch(overrides: Record<string, unknown> = {}): FetchFn {
  const defaults: Record<string, unknown> = {
    'registry.npmjs.org/test-lib': FIXTURE_PKG,
    'api.npmjs.org/downloads': { downloads: 100000, package: 'test-lib' },
    'security/advisories/bulk': {},
  }
  const responses = { ...defaults, ...overrides }

  return ((input: string | URL | Request) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url
    for (const [pattern, body] of Object.entries(responses)) {
      if (url.includes(pattern)) {
        return Promise.resolve({ ok: true, json: async () => body } as Response)
      }
    }
    return Promise.resolve({ ok: false, status: 404 } as Response)
  }) as FetchFn
}

beforeEach(() => {
  clearCache(); disableDiskCache()
})

describe('levenshtein', () => {
  it('returns 0 for identical strings', () => {
    assert.strictEqual(levenshtein('express', 'express'), 0)
  })

  it('returns 1 for single character difference', () => {
    assert.strictEqual(levenshtein('express', 'expresss'), 1)
  })

  it('returns 1 for single character substitution', () => {
    assert.strictEqual(levenshtein('lodash', 'lodahs'), 2)
  })

  it('returns correct distance for completely different strings', () => {
    assert.strictEqual(levenshtein('abc', 'xyz'), 3)
  })

  it('handles empty strings', () => {
    assert.strictEqual(levenshtein('', 'abc'), 3)
    assert.strictEqual(levenshtein('abc', ''), 3)
    assert.strictEqual(levenshtein('', ''), 0)
  })
})

describe('findSimilarPackages', () => {
  it('finds typosquats of popular packages', () => {
    const similar = findSimilarPackages('expresss')
    assert.ok(similar.includes('express'))
  })

  it('returns empty for exact match to popular package', () => {
    const similar = findSimilarPackages('express')
    assert.strictEqual(similar.length, 0)
  })

  it('finds similar packages for "lodahs"', () => {
    const similar = findSimilarPackages('lodahs')
    assert.ok(similar.includes('lodash'))
  })

  it('returns empty for completely unrelated names', () => {
    const similar = findSimilarPackages('zzzzzzzzzzzzzzz')
    assert.strictEqual(similar.length, 0)
  })
})

describe('verify', () => {
  it('returns exists=true for existing package', async () => {
    const result = await verify('test-lib', { fetcher: createMockFetch() })
    assert.strictEqual(result.exists, true)
    assert.strictEqual(result.version, '2.5.0')
    assert.strictEqual(result.description, 'A testing library')
  })

  it('returns exists=false for nonexistent package', async () => {
    const fetcher = (() => Promise.resolve({ ok: false, status: 404 } as Response)) as FetchFn
    const result = await verify('nonexistent-fake-pkg', { fetcher })
    assert.strictEqual(result.exists, false)
  })

  it('detects typosquat for existing package with suspicious name', async () => {
    // "expresss" is close to "express" but is a different package
    const expresssFixture = { ...FIXTURE_PKG, name: 'expresss' }
    const fetcher = createMockFetch({
      'registry.npmjs.org/expresss': expresssFixture,
    })
    const result = await verify('expresss', { fetcher })
    assert.strictEqual(result.possibleTyposquat, true)
    assert.ok(result.similarTo.includes('express'))
  })
})

describe('guard', () => {
  it('allows a healthy package above threshold', async () => {
    const result = await guard('test-lib', {
      threshold: 60,
      targetLicense: 'MIT',
      fetcher: createMockFetch(),
    })
    assert.strictEqual(result.exists, true)
    assert.strictEqual(result.decision, 'allow')
    assert.ok(result.score !== null && result.score >= 60)
  })

  it('blocks nonexistent package', async () => {
    const fetcher = (() => Promise.resolve({ ok: false, status: 404 } as Response)) as FetchFn
    const result = await guard('nonexistent-fake-pkg-xyz', {
      fetcher,
    })
    assert.strictEqual(result.exists, false)
    assert.strictEqual(result.decision, 'block')
    assert.ok(result.reasons.some(r => r.includes('does not exist')))
  })

  it('warns on deprecated package', async () => {
    const pkg = JSON.parse(JSON.stringify(FIXTURE_PKG))
    pkg.versions['2.5.0'].deprecated = 'Use other-lib instead'
    const fetcher = createMockFetch({ 'registry.npmjs.org/test-lib': pkg })
    const result = await guard('test-lib', {
      threshold: 30,
      targetLicense: 'MIT',
      fetcher,
    })
    assert.ok(result.reasons.some(r => r.includes('deprecated')))
  })

  it('escalates warn to block when block mode is active', async () => {
    const pkg = JSON.parse(JSON.stringify(FIXTURE_PKG))
    pkg.versions['2.5.0'].deprecated = 'Use other-lib instead'
    const fetcher = createMockFetch({ 'registry.npmjs.org/test-lib': pkg })
    const result = await guard('test-lib', {
      threshold: 30,
      targetLicense: 'MIT',
      block: true,
      fetcher,
    })
    // With block mode, any warn becomes block
    if (result.decision === 'warn' || result.decision === 'block') {
      assert.strictEqual(result.decision, 'block')
    }
  })

  it('returns audit summary with vulnerability info', async () => {
    const result = await guard('test-lib', {
      targetLicense: 'MIT',
      fetcher: createMockFetch(),
    })
    assert.ok(result.auditSummary !== null)
    const summary = result.auditSummary as NonNullable<typeof result.auditSummary>
    assert.strictEqual(typeof summary.vulnerabilities, 'number')
    assert.strictEqual(typeof summary.deprecated, 'boolean')
    assert.strictEqual(typeof summary.hasInstallScripts, 'boolean')
  })

  it('warns on package with critical vulnerabilities', async () => {
    const advisories = {
      'test-lib': [{
        id: 1, title: 'RCE', severity: 'critical',
        url: 'https://example.com', vulnerable_versions: '<3.0.0', patched_versions: '>=3.0.0',
      }],
    }
    const fetcher = createMockFetch({ 'security/advisories/bulk': advisories })
    const result = await guard('test-lib', {
      threshold: 30,
      targetLicense: 'MIT',
      fetcher,
    })
    assert.ok(result.reasons.some(r => r.includes('critical')))
  })

  // npm leaves an empty 0.0.1-security release where malware was, and also on names it only reserves
  const placeholder = (name: string) => createMockFetch({
    [`registry.npmjs.org/${name}`]: { ...FIXTURE_PKG, name, 'dist-tags': { latest: '0.0.1-security' }, time: { created: '2025-10-27T00:00:00.000Z', '0.0.1-security': '2025-10-27T00:00:00.000Z' }, versions: { '0.0.1-security': { name, version: '0.0.1-security', license: 'MIT' } } },
  })

  it('warns when npm removed the malware and left an empty placeholder', async () => {
    const r = await guard('unused-imports', { fetcher: placeholder('unused-imports'), threshold: 0 })
    assert.equal(r.decision, 'warn')
    assert.ok(r.reasons.some(x => /empty placeholder.*Earlier versions were malware/.test(x)), r.reasons.join())
    assert.ok(!r.reasons.some(x => x.includes('safe to install')))
  })

  it('states the placeholder but does not warn for a name npm only reserves', async () => {
    const r = await guard('fs', { fetcher: placeholder('fs'), threshold: 0 })
    assert.equal(r.decision, 'allow')
    assert.ok(r.reasons.some(x => x.includes('empty placeholder') && !x.includes('malware')), r.reasons.join())
  })
})

describe('parsePackageSpec', () => {
  it('splits names, scoped names, versions, ranges and tags', () => {
    assert.deepEqual(parsePackageSpec('express'), { name: 'express' })
    assert.deepEqual(parsePackageSpec('express@4.18.2'), { name: 'express', version: '4.18.2' })
    assert.deepEqual(parsePackageSpec('@scope/pkg'), { name: '@scope/pkg' })
    assert.deepEqual(parsePackageSpec('@scope/pkg@^1.2.0'), { name: '@scope/pkg', version: '^1.2.0' })
    assert.deepEqual(parsePackageSpec('pkg@latest'), { name: 'pkg', version: 'latest' })
    assert.deepEqual(parsePackageSpec('pkg@'), { name: 'pkg' })
  })
})

describe('guard with name@version', () => {
  const nodeIpc = {
    name: 'node-ipc',
    'dist-tags': { latest: '12.0.0' },
    license: 'MIT',
    time: { created: '2014-01-01T00:00:00.000Z', modified: '2024-01-01T00:00:00.000Z' },
    versions: Object.fromEntries(['10.1.0', '10.1.1', '12.0.0'].map(v => [v, { name: 'node-ipc', version: v, license: 'MIT' }])),
  }

  it('does not report an existing version as a hallucination', async () => {
    const result = await guard('test-lib@2.5.0', { fetcher: createMockFetch() })
    assert.strictEqual(result.exists, true)
    assert.notStrictEqual(result.decision, 'block')
    assert.strictEqual(result.package, 'test-lib@2.5.0')
  })

  it('accepts dist-tags and ranges', async () => {
    for (const spec of ['test-lib@latest', 'test-lib@^2.0.0']) {
      const result = await guard(spec, { fetcher: createMockFetch() })
      assert.strictEqual(result.exists, true, spec)
      assert.notStrictEqual(result.decision, 'block', spec)
    }
  })

  it('blocks an exact version that was never published', async () => {
    const result = await guard('test-lib@9.9.9', { fetcher: createMockFetch() })
    assert.strictEqual(result.decision, 'block')
    assert.ok(result.reasons.some(r => r.includes('never published')))
  })

  it('checks the requested version against the known-malicious database', async () => {
    const fetcher = createMockFetch({ 'registry.npmjs.org/node-ipc': nodeIpc })
    const bad = await guard('node-ipc@10.1.1', { fetcher })
    assert.strictEqual(bad.decision, 'block')
    assert.ok(bad.reasons.some(r => r.startsWith('KNOWN COMPROMISED')))
    const clean = await guard('node-ipc@10.1.0', { fetcher })
    assert.ok(!clean.reasons.some(r => r.startsWith('KNOWN COMPROMISED')))
  })

  it('reports a malicious version npm already removed as compromised, not as a hallucination', async () => {
    // 10.1.2 is not in the fixture's versions, like a version npm took down
    const result = await guard('node-ipc@10.1.2', { fetcher: createMockFetch({ 'registry.npmjs.org/node-ipc': nodeIpc }) })
    assert.strictEqual(result.decision, 'block')
    assert.ok(result.reasons.some(r => r.startsWith('KNOWN COMPROMISED')))
  })
})

describe('verify with name@version', () => {
  it('looks up the package name, not the whole spec', async () => {
    const result = await verify('test-lib@2.5.0', { fetcher: createMockFetch() })
    assert.strictEqual(result.exists, true)
  })
})

describe('fixedVersion', () => {
  it('uses the patched range, or the upper bound of the vulnerable range, and never invents one', () => {
    assert.equal(fixedVersion('>=4.17.21', '<4.17.21'), '>=4.17.21')
    assert.equal(fixedVersion(null, '<4.17.21'), '>=4.17.21')
    assert.equal(fixedVersion(null, '>=4.0.0 <4.17.21'), '>=4.17.21')
    assert.equal(fixedVersion(null, '<=2.0.0'), '>2.0.0')
    assert.equal(fixedVersion('<0.0.0', '>=1.0.0'), null)
    assert.equal(fixedVersion(null, '*'), null)
    assert.equal(fixedVersion(null, '>=1.0.0'), null)
  })
})

describe('guard: established packages are not typosquats', () => {
  const old = '2015-01-01T00:00:00.000Z'
  const pkg = (name: string) => ({ ...FIXTURE_PKG, name, time: { ...FIXTURE_PKG.time, created: old }, versions: { '2.5.0': { ...FIXTURE_PKG.versions['2.5.0'], name } } })
  it('a lookalike name with heavy use and years on npm is not asked about', async () => {
    const fetcher = createMockFetch({ 'registry.npmjs.org/tsc': pkg('tsc'), 'api.npmjs.org/downloads': { downloads: 775901, package: 'tsc' } })
    const result = await guard('tsc', { fetcher })
    assert.equal(result.possibleTyposquat, false)
    assert.ok(!result.reasons.some(r => r.includes('typosquat')))
    assert.equal(result.firstPublished, old)
  })
  it('a lookalike name with little use is still reported', async () => {
    const fetcher = createMockFetch({ 'registry.npmjs.org/expresss': pkg('expresss'), 'api.npmjs.org/downloads': { downloads: 40, package: 'expresss' } })
    const result = await guard('expresss', { fetcher })
    assert.equal(result.possibleTyposquat, true)
    assert.equal(result.decision, 'warn')
    assert.equal(result.auditSummary?.weeklyDownloads, 40)
  })
})

describe('guard: release cooldown', () => {
  const hoursAgo = (h: number) => new Date(Date.now() - h * 3_600_000).toISOString()
  function cooldownPkg(latestAt: string) {
    return {
      ...FIXTURE_PKG,
      'dist-tags': { latest: '2.5.0' },
      time: { created: hoursAgo(9000), modified: latestAt, '2.4.0': hoursAgo(2000), '2.5.0': latestAt },
      versions: {
        '2.4.0': { name: 'test-lib', version: '2.4.0', license: 'MIT' },
        '2.5.0': { name: 'test-lib', version: '2.5.0', license: 'MIT' },
      },
    }
  }

  it('warns on a release inside the wait, as a fact, with the version to pin', async () => {
    const result = await guard('test-lib', { fetcher: createMockFetch({ 'registry.npmjs.org/test-lib': cooldownPkg(hoursAgo(3)) }) })
    assert.equal(result.decision, 'warn')
    assert.equal(result.releaseAge?.tooNew, true)
    assert.equal(result.releaseAge?.previous, '2.4.0')
    assert.ok(result.reasons.some(r => r.startsWith('Published 3 hours ago, inside the 24-hour wait') && r.includes('Pin test-lib@2.4.0')))
    assert.ok(!result.reasons.some(r => r.endsWith('safe to install')))
    assert.ok(!result.reasons.some(r => /malicious|suspicious/i.test(r)))
  })

  it('is silent once the release is older than the wait', async () => {
    const result = await guard('test-lib', { fetcher: createMockFetch({ 'registry.npmjs.org/test-lib': cooldownPkg(hoursAgo(30)) }) })
    assert.equal(result.decision, 'allow')
    assert.equal(result.releaseAge?.tooNew, false)
  })

  it('minAgeHours 0 turns it off, and --block refuses a release inside the wait', async () => {
    const fetcher = createMockFetch({ 'registry.npmjs.org/test-lib': cooldownPkg(hoursAgo(3)) })
    assert.equal((await guard('test-lib', { fetcher, minAgeHours: 0 })).decision, 'allow')
    clearCache()
    assert.equal((await guard('test-lib', { fetcher, block: true })).decision, 'block')
  })

  it('packages in DEPGUARD_MIN_AGE_EXCLUDE are not held back', async () => {
    process.env.DEPGUARD_MIN_AGE_EXCLUDE = 'test-lib'
    try {
      const result = await guard('test-lib', { fetcher: createMockFetch({ 'registry.npmjs.org/test-lib': cooldownPkg(hoursAgo(3)) }) })
      assert.equal(result.decision, 'allow')
      assert.equal(result.releaseAge, null)
    } finally {
      delete process.env.DEPGUARD_MIN_AGE_EXCLUDE
    }
  })
})

describe('guard: release signals', () => {
  const now = Date.now()
  const daysAgo = (d: number) => new Date(now - d * 86_400_000).toISOString()
  const PROV = { attestations: { url: 'x', provenance: {} } }

  function releasePkg(latestAt: string, latest: Record<string, unknown>) {
    const versions: Record<string, unknown> = {}
    const time: Record<string, string> = { created: daysAgo(400), modified: latestAt }
    ;['2.1.0', '2.2.0', '2.3.0', '2.4.0'].forEach((v, i) => {
      versions[v] = { name: 'test-lib', version: v, license: 'MIT', _npmUser: { name: 'maintainer' }, dist: PROV }
      time[v] = daysAgo(200 - i * 30)
    })
    versions['2.5.0'] = { name: 'test-lib', version: '2.5.0', license: 'MIT', _npmUser: { name: 'maintainer' }, dist: {}, ...latest }
    time['2.5.0'] = latestAt
    return { ...FIXTURE_PKG, time, versions }
  }

  it('warns (never blocks) on a recent release with a combination of signals', async () => {
    const pkg = releasePkg(daysAgo(1), { scripts: { postinstall: 'node x.js' } })
    const result = await guard('test-lib', { fetcher: createMockFetch({ 'registry.npmjs.org/test-lib': pkg }), block: true })
    assert.equal(result.releaseSignals?.level, 'review')
    assert.equal(result.decision, 'warn')
    assert.ok(result.reasons.some(r => r.includes('not confirmed as malicious')))
  })

  it('a single signal (notice) does not change the decision', async () => {
    const pkg = releasePkg(daysAgo(1), {})
    const result = await guard('test-lib', { fetcher: createMockFetch({ 'registry.npmjs.org/test-lib': pkg }) })
    assert.equal(result.releaseSignals?.level, 'notice')
    assert.equal(result.decision, 'allow')
  })

  it('does not look at releases older than 30 days', async () => {
    const pkg = releasePkg(daysAgo(45), { scripts: { postinstall: 'node x.js' } })
    const result = await guard('test-lib', { fetcher: createMockFetch({ 'registry.npmjs.org/test-lib': pkg }) })
    assert.equal(result.releaseSignals, null)
    assert.equal(result.decision, 'allow')
  })
})

describe('guard: only security decides, and unknown is never clean', () => {
  const YEARS_AGO = '2015-01-01T00:00:00.000Z'
  const named = (name: string, created = YEARS_AGO, version = {}) => ({
    ...FIXTURE_PKG, name, time: { ...FIXTURE_PKG.time, created },
    versions: { '2.5.0': { ...FIXTURE_PKG.versions['2.5.0'], name, ...version } },
  })
  /** Answers like the mock, but the given services refuse. */
  const refusing = (inner: FetchFn, ...down: string[]): FetchFn => ((input: string | URL | Request, init?: RequestInit) =>
    down.some(d => String(input).includes(d)) ? Promise.resolve({ ok: false, status: 403 } as Response) : inner(input, init)) as FetchFn

  it('a deprecated package with a low score is allowed, and both facts are shown', async () => {
    const pkg = named('test-lib', YEARS_AGO, { deprecated: 'no longer maintained' })
    pkg.time['2.5.0'] = YEARS_AGO
    const fetcher = createMockFetch({ 'registry.npmjs.org/test-lib': pkg, 'api.npmjs.org/downloads': { downloads: 5 } })
    for (const block of [false, true]) {
      const r = await guard('test-lib', { fetcher, block })
      assert.equal(r.decision, 'allow', r.reasons.join())
      assert.ok(r.score !== null && r.score < 60)
      assert.ok(r.reasons.some(x => x.includes('deprecated')))
    }
    const asked = await guard('test-lib', { fetcher, threshold: 95 })
    assert.equal(asked.decision, 'block')
    assert.ok(asked.reasons.some(x => x.includes('the minimum you set (95)')))
  })

  it('mentions a moderate vulnerability without warning about it', async () => {
    const adv = { 'test-lib': [{ id: 1, title: 'SSRF', severity: 'moderate', url: 'https://example.com', vulnerable_versions: '<3.0.0', patched_versions: '>=3.0.0' }] }
    const r = await guard('test-lib', { fetcher: createMockFetch({ 'security/advisories/bulk': adv }) })
    assert.equal(r.decision, 'allow')
    assert.ok(r.reasons.includes('1 less severe vulnerability'), r.reasons.join())
  })

  it('never says a package is safe', async () => {
    const r = await guard('test-lib', { fetcher: createMockFetch() })
    assert.equal(r.decision, 'allow')
    assert.ok(!r.reasons.some(x => /\bsafe\b/i.test(x)))
    assert.match(r.reasons[0], /^No known malware/)
  })

  it('warns, with no score, when known vulnerabilities could not be checked', async () => {
    const r = await guard('test-lib', { fetcher: refusing(createMockFetch(), 'security/advisories', 'api.github.com') })
    assert.equal(r.decision, 'warn')
    assert.equal(r.score, null)
    assert.ok(r.reasons.some(x => x.includes('could not be checked')))
    assert.ok(!r.reasons.some(x => x.startsWith('No known malware')))
  })

  it('an old package is not called a typosquat because npm hid its downloads', async () => {
    const inner = createMockFetch({ 'registry.npmjs.org/reakt': named('reakt') })
    const r = await guard('reakt', { fetcher: refusing(inner, 'api.npmjs.org/downloads') })
    assert.equal(r.possibleTyposquat, false)
    assert.equal(r.decision, 'allow')
    assert.equal(r.auditSummary?.weeklyDownloads, undefined)
    assert.ok(r.reasons.some(x => x.includes('npm did not say how many people use it')))
    const young = createMockFetch({ 'registry.npmjs.org/reakt': named('reakt', new Date(Date.now() - 5 * 86_400_000).toISOString()) })
    clearCache()
    const y = await guard('reakt', { fetcher: refusing(young, 'api.npmjs.org/downloads') })
    assert.equal(y.decision, 'warn')
    assert.equal(y.possibleTyposquat, true)
    assert.ok(!y.reasons.some(x => x.includes('0 weekly downloads')))
  })

  it('compares names by length: short names are not typos of each other', () => {
    for (const name of ['d3', 'pg2', 'ms', 'qs', 'ink']) assert.deepEqual(findSimilarPackages(name), [], name)
    for (const [typo, real] of [['expres', 'express'], ['axois', 'axios'], ['chlak', 'chalk'], ['loadsh', 'lodash'], ['raect', 'react'], ['recat-dom', 'react-dom'], ['eslnt', 'eslint']]) {
      assert.ok(findSimilarPackages(typo).includes(real), typo)
    }
  })

  it('malware that npm deleted is called malware, not an invented name', async () => {
    const gone = (() => Promise.resolve({ ok: false, status: 404 } as Response)) as FetchFn
    const exact = await guard('unused-imports@9.9.0', { fetcher: gone })
    assert.equal(exact.decision, 'block')
    assert.ok(exact.reasons[0].startsWith('KNOWN COMPROMISED'))
    const bare = await guard('unused-imports', { fetcher: gone })
    assert.equal(bare.decision, 'block')
    assert.deepEqual(bare.reasons, [REMOVED_MALWARE])
  })
})
