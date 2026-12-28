import { describe, it, beforeEach, afterEach } from 'node:test'
import assert from 'node:assert/strict'
import { writeFileSync, mkdirSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { auditBulk, auditProject } from '../src/bulk.js'
import { clearCache, disableDiskCache } from '../src/registry.js'
import type { FetchFn } from '../src/types.js'

function makePkg(name: string) {
  return {
    name,
    description: `A ${name} package`,
    'dist-tags': { latest: '1.0.0' },
    license: 'MIT',
    time: {
      created: '2024-01-01T00:00:00.000Z',
      modified: '2025-06-01T00:00:00.000Z',
      '1.0.0': '2025-06-01T00:00:00.000Z',
    },
    versions: {
      '1.0.0': { name, version: '1.0.0', license: 'MIT', dependencies: {} },
    },
  }
}

function createMockFetch(packages: string[], advisories: Record<string, unknown> = {}): FetchFn {
  const pkgMap: Record<string, unknown> = {}
  for (const name of packages) {
    pkgMap[`registry.npmjs.org/${name}`] = makePkg(name)
  }

  return ((input: string | URL | Request) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url
    for (const [pattern, body] of Object.entries(pkgMap)) {
      if (url.includes(pattern)) {
        return Promise.resolve({ ok: true, json: async () => body } as Response)
      }
    }
    if (url.includes('api.npmjs.org/downloads')) {
      return Promise.resolve({ ok: true, json: async () => ({ downloads: 50000 }) } as Response)
    }
    if (url.includes('security/advisories/bulk')) {
      return Promise.resolve({ ok: true, json: async () => advisories } as Response)
    }
    return Promise.resolve({ ok: false, status: 404 } as Response)
  }) as FetchFn
}

beforeEach(() => {
  clearCache(); disableDiskCache()
})

describe('auditBulk', () => {
  it('audits multiple packages and aggregates results', async () => {
    const packages = ['pkg-a', 'pkg-b', 'pkg-c']
    const fetcher = createMockFetch(packages)
    const report = await auditBulk(packages, { fetcher })

    assert.strictEqual(report.total, 3)
    assert.strictEqual(report.clean, 3)
    assert.strictEqual(report.vulnerable, 0)
    assert.strictEqual(report.deprecated, 0)
    assert.strictEqual(report.results.length, 3)
    assert.deepStrictEqual(report.summary, { critical: 0, high: 0, moderate: 0, low: 0 })

    const names = report.results.map(r => r.name)
    assert.ok(names.includes('pkg-a'))
    assert.ok(names.includes('pkg-b'))
    assert.ok(names.includes('pkg-c'))
  })

  it('returns empty report for empty array', async () => {
    const fetcher = createMockFetch([])
    const report = await auditBulk([], { fetcher })

    assert.strictEqual(report.total, 0)
    assert.strictEqual(report.clean, 0)
    assert.strictEqual(report.vulnerable, 0)
    assert.strictEqual(report.deprecated, 0)
    assert.strictEqual(report.results.length, 0)
    assert.deepStrictEqual(report.summary, { critical: 0, high: 0, moderate: 0, low: 0 })
  })

  it('respects concurrency by batching requests', async () => {
    const packages = ['a', 'b', 'c', 'd', 'e', 'f', 'g']
    const inFlight: number[] = []
    let maxInFlight = 0

    const fetcher = ((input: string | URL | Request) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url

      // Track concurrency for registry fetches only
      if (url.includes('registry.npmjs.org/') && !url.includes('security') && !url.includes('search')) {
        inFlight.push(1)
        if (inFlight.length > maxInFlight) maxInFlight = inFlight.length
        return new Promise<Response>(resolve => {
          setTimeout(() => {
            inFlight.pop()
            const name = url.split('/').pop() ?? 'unknown'
            resolve({ ok: true, json: async () => makePkg(name) } as Response)
          }, 10)
        })
      }
      if (url.includes('api.npmjs.org/downloads')) {
        return Promise.resolve({ ok: true, json: async () => ({ downloads: 1000 }) } as Response)
      }
      if (url.includes('security/advisories/bulk')) {
        return Promise.resolve({ ok: true, json: async () => ({}) } as Response)
      }
      return Promise.resolve({ ok: false, status: 404 } as Response)
    }) as FetchFn

    const report = await auditBulk(packages, { fetcher, concurrency: 2 })

    assert.strictEqual(report.total, 7)
    // With concurrency=2, we should never have more than 2 registry fetches in flight
    assert.ok(maxInFlight <= 2, `Expected max 2 in flight, got ${maxInFlight}`)
  })
})

describe('auditProject', () => {
  const tmpDir = join(process.cwd(), '.test-tmp-project')

  beforeEach(() => {
    mkdirSync(tmpDir, { recursive: true })
  })

  afterEach(() => {
    rmSync(tmpDir, { recursive: true, force: true })
  })

  it('audits dependencies from package.json file', async () => {
    const pkg = {
      name: 'test-project',
      license: 'MIT',
      dependencies: { 'pkg-a': '^1.0.0', 'pkg-b': '^2.0.0' },
      devDependencies: { 'pkg-dev': '^1.0.0' },
    }
    const filePath = join(tmpDir, 'package.json')
    writeFileSync(filePath, JSON.stringify(pkg))

    const fetcher = createMockFetch(['pkg-a', 'pkg-b'])
    const report = await auditProject(filePath, { fetcher })

    // Should only audit deps, not devDeps
    assert.strictEqual(report.total, 2)
    const names = report.results.map(r => r.name)
    assert.ok(names.includes('pkg-a'))
    assert.ok(names.includes('pkg-b'))
  })

  it('includes devDependencies when requested', async () => {
    const pkg = {
      name: 'test-project',
      dependencies: { 'pkg-a': '^1.0.0' },
      devDependencies: { 'pkg-dev': '^1.0.0' },
    }
    const filePath = join(tmpDir, 'package.json')
    writeFileSync(filePath, JSON.stringify(pkg))

    const fetcher = createMockFetch(['pkg-a', 'pkg-dev'])
    const report = await auditProject(filePath, { fetcher, includeDevDependencies: true })

    assert.strictEqual(report.total, 2)
    const names = report.results.map(r => r.name)
    assert.ok(names.includes('pkg-a'))
    assert.ok(names.includes('pkg-dev'))
  })

  it('uses project license as target if not set', async () => {
    const pkg = {
      name: 'test-project',
      license: 'Apache-2.0',
      dependencies: { 'pkg-a': '^1.0.0' },
    }
    const filePath = join(tmpDir, 'package.json')
    writeFileSync(filePath, JSON.stringify(pkg))

    const fetcher = createMockFetch(['pkg-a'])
    const report = await auditProject(filePath, { fetcher })

    assert.strictEqual(report.results[0].licenseCompatibility.targetLicense, 'Apache-2.0')
  })

  it('warns when no lock file is present', async () => {
    const pkg = {
      name: 'test-project',
      license: 'MIT',
      dependencies: { 'pkg-a': '^1.0.0' },
    }
    const filePath = join(tmpDir, 'package.json')
    writeFileSync(filePath, JSON.stringify(pkg))

    const fetcher = createMockFetch(['pkg-a'])
    const report = await auditProject(filePath, { fetcher })

    assert.ok(report.warnings, 'Expected warnings array')
    assert.ok(report.warnings?.some(w => w.includes('No lock file found')))
    assert.strictEqual(report.transitiveSummary, undefined)
  })

  it('says nothing is missing when a project without dependencies has an empty lock file', async () => {
    const filePath = join(tmpDir, 'package.json')
    writeFileSync(filePath, JSON.stringify({ name: 'no-deps', license: 'MIT' }))
    writeFileSync(join(tmpDir, 'package-lock.json'), JSON.stringify({ lockfileVersion: 3, packages: { '': { name: 'no-deps' } } }))
    const report = await auditProject(filePath, { fetcher: async () => new Response('{}') })
    assert.strictEqual(report.warnings, undefined)
  })

  it('names the lock file it could not read instead of saying there is none', async () => {
    const filePath = join(tmpDir, 'package.json')
    writeFileSync(filePath, JSON.stringify({ name: 'broken', license: 'MIT' }))
    for (const lock of ['{ not json', '{}', JSON.stringify({ packages: { '': {} } })]) {
      writeFileSync(join(tmpDir, 'package-lock.json'), lock)
      if (lock.includes('packages')) writeFileSync(filePath, JSON.stringify({ name: 'broken', devDependencies: { a: '^1.0.0' } }))
      const report = await auditProject(filePath, { fetcher: async () => new Response('{}') })
      assert.ok(report.warnings?.some(w => w.includes('could be read from package-lock.json')), lock)
      assert.ok(!report.warnings?.some(w => w.includes('No lock file found')), lock)
    }
  })

  it('audits transitive deps from lock file and merges into summary', async () => {
    const pkg = {
      name: 'test-project',
      license: 'MIT',
      dependencies: { 'pkg-a': '^1.0.0' },
    }
    const filePath = join(tmpDir, 'package.json')
    writeFileSync(filePath, JSON.stringify(pkg))

    // Create a package-lock.json with a transitive dep
    const lockFile = {
      name: 'test-project',
      lockfileVersion: 3,
      packages: {
        '': { name: 'test-project', version: '1.0.0' },
        'node_modules/pkg-a': { version: '1.0.0' },
        'node_modules/transitive-dep': { version: '2.3.0' },
        'node_modules/another-transitive': { version: '0.5.1' },
      },
    }
    writeFileSync(join(tmpDir, 'package-lock.json'), JSON.stringify(lockFile))

    // Mock fetcher that returns advisories for the transitive dep
    const transitiveAdvisory = {
      'transitive-dep': [{
        id: 1001,
        title: 'Prototype Pollution in transitive-dep',
        severity: 'high',
        url: 'https://github.com/advisories/GHSA-1',
        vulnerable_versions: '<=2.5.0',
        patched_versions: '>=2.6.0',
      }],
    }

    const baseFetcher = createMockFetch(['pkg-a'])
    const fetcher = ((input: string | URL | Request, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url

      // Intercept bulk advisory calls that include transitive deps
      if (url.includes('security/advisories/bulk') && init?.body) {
        const body = JSON.parse(init.body as string)
        if ('transitive-dep' in body) {
          return Promise.resolve({ ok: true, json: async () => transitiveAdvisory } as Response)
        }
      }

      return baseFetcher(input, init)
    }) as FetchFn

    const report = await auditProject(filePath, { fetcher })

    // Direct deps still audited
    assert.strictEqual(report.total, 1)
    assert.ok(report.results.some(r => r.name === 'pkg-a'))

    // Transitive summary present
    const ts = report.transitiveSummary
    assert.ok(ts, 'Expected transitiveSummary')
    assert.strictEqual(ts.totalDeps, 2) // transitive-dep + another-transitive
    assert.strictEqual(ts.vulnerable, 1)
    assert.strictEqual(ts.high, 1)
    assert.strictEqual(ts.critical, 0)

    // Merged summary includes transitive vulns
    assert.strictEqual(report.summary.high, 1)

    // Warnings mention transitive vulns
    assert.ok(report.warnings?.some(w => w.includes('transitive')))
  })

  it('audits direct deps at the installed version, not the latest', async () => {
    writeFileSync(join(tmpDir, 'package.json'), JSON.stringify({ name: 'p', dependencies: { 'pkg-a': '^1.0.0' } }))
    writeFileSync(join(tmpDir, 'package-lock.json'), JSON.stringify({
      lockfileVersion: 3,
      packages: { '': { name: 'p' }, 'node_modules/pkg-a': { version: '1.0.0' } },
    }))
    const registryPkg = {
      ...makePkg('pkg-a'),
      'dist-tags': { latest: '2.0.0' },
      versions: {
        '1.0.0': { name: 'pkg-a', version: '1.0.0', license: 'MIT', dependencies: {} },
        '2.0.0': { name: 'pkg-a', version: '2.0.0', license: 'MIT', dependencies: {} },
      },
    }
    const sentVersions: string[] = []
    const fetcher = ((input: string | URL | Request, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url
      if (url.includes('registry.npmjs.org/pkg-a')) {
        return Promise.resolve({ ok: true, json: async () => registryPkg } as Response)
      }
      if (url.includes('security/advisories/bulk') && init?.body) {
        const body = JSON.parse(init.body as string) as Record<string, string[]>
        if (body['pkg-a']) sentVersions.push(...body['pkg-a'])
        return Promise.resolve({ ok: true, json: async () => ({}) } as Response)
      }
      return createMockFetch([])(input, init)
    }) as FetchFn

    const report = await auditProject(join(tmpDir, 'package.json'), { fetcher })
    assert.strictEqual(report.results[0].version, '1.0.0')
    assert.deepStrictEqual(sentVersions, ['1.0.0'])
    assert.strictEqual(report.transitiveSummary?.totalDeps, 0)
  })

  it('checks every installed copy of a transitive dep and attributes advisories to the exact version', async () => {
    writeFileSync(join(tmpDir, 'package.json'), JSON.stringify({ name: 'p', dependencies: { 'pkg-a': '^1.0.0' } }))
    writeFileSync(join(tmpDir, 'package-lock.json'), JSON.stringify({
      lockfileVersion: 3,
      packages: {
        '': { name: 'p' },
        'node_modules/pkg-a': { version: '1.0.0' },
        'node_modules/shared': { version: '2.0.0' },
        'node_modules/pkg-a/node_modules/shared': { version: '1.4.0' },
      },
    }))
    const advisory = { id: 7, title: 'RCE in shared', severity: 'critical', url: 'https://github.com/advisories/GHSA-x', vulnerable_versions: '<1.5.0', patched_versions: '>=1.5.0' }
    const base = createMockFetch(['pkg-a'])
    const fetcher = ((input: string | URL | Request, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url
      if (url.includes('security/advisories/bulk') && init?.body) {
        const body = JSON.parse(init.body as string) as Record<string, string[]>
        const hit = body.shared?.[0] === '1.4.0'
        return Promise.resolve({ ok: true, json: async () => (hit ? { shared: [advisory] } : {}) } as Response)
      }
      return base(input, init)
    }) as FetchFn

    const report = await auditProject(join(tmpDir, 'package.json'), { fetcher })
    const ts = report.transitiveSummary
    assert.ok(ts)
    assert.strictEqual(ts.totalDeps, 2)
    assert.strictEqual(ts.vulnerable, 1)
    assert.strictEqual(ts.details[0].name, 'shared')
    assert.strictEqual(ts.details[0].version, '1.4.0')
    assert.strictEqual(ts.critical, 1)
  })

  it('reports clean transitive summary when no transitive vulns found', async () => {
    const pkg = {
      name: 'test-project',
      license: 'MIT',
      dependencies: { 'pkg-a': '^1.0.0' },
    }
    const filePath = join(tmpDir, 'package.json')
    writeFileSync(filePath, JSON.stringify(pkg))

    const lockFile = {
      name: 'test-project',
      lockfileVersion: 3,
      packages: {
        '': { name: 'test-project', version: '1.0.0' },
        'node_modules/pkg-a': { version: '1.0.0' },
        'node_modules/safe-transitive': { version: '3.0.0' },
      },
    }
    writeFileSync(join(tmpDir, 'package-lock.json'), JSON.stringify(lockFile))

    const fetcher = createMockFetch(['pkg-a'])
    const report = await auditProject(filePath, { fetcher })

    const ts = report.transitiveSummary
    assert.ok(ts, 'Expected transitiveSummary')
    assert.strictEqual(ts.totalDeps, 1) // safe-transitive
    assert.strictEqual(ts.vulnerable, 0)
    assert.strictEqual(ts.critical, 0)
    assert.strictEqual(ts.high, 0)
  })

  it('records pulledInBy for transitive vulnerabilities', async () => {
    const pkg = {
      name: 'test-project',
      license: 'MIT',
      dependencies: { 'pkg-a': '^1.0.0' },
    }
    writeFileSync(join(tmpDir, 'package.json'), JSON.stringify(pkg))

    // pkg-a explicitly pulls vuln-leaf as a transitive
    const lockFile = {
      name: 'test-project',
      lockfileVersion: 3,
      packages: {
        '': { name: 'test-project', dependencies: { 'pkg-a': '^1.0.0' } },
        'node_modules/pkg-a': {
          version: '1.0.0',
          dependencies: { 'vuln-leaf': '^2.0.0' },
        },
        'node_modules/vuln-leaf': { version: '2.3.0' },
      },
    }
    writeFileSync(join(tmpDir, 'package-lock.json'), JSON.stringify(lockFile))

    const advisoryResp = {
      'vuln-leaf': [{
        id: 9001,
        title: 'Test vuln in vuln-leaf',
        severity: 'high',
        url: 'https://github.com/advisories/GHSA-vl',
        vulnerable_versions: '<=2.5.0',
        patched_versions: '>=2.6.0',
      }],
    }

    const baseFetcher = createMockFetch(['pkg-a'])
    const fetcher = ((input: string | URL | Request, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url
      if (url.includes('security/advisories/bulk') && init?.body) {
        const body = JSON.parse(init.body as string)
        if ('vuln-leaf' in body) {
          return Promise.resolve({ ok: true, json: async () => advisoryResp } as Response)
        }
      }
      return baseFetcher(input, init)
    }) as FetchFn

    const report = await auditProject(join(tmpDir, 'package.json'), { fetcher })

    const ts = report.transitiveSummary
    assert.ok(ts, 'Expected transitiveSummary')
    const leaf = ts.details.find(d => d.name === 'vuln-leaf')
    assert.ok(leaf, 'Expected vuln-leaf in details')
    assert.deepStrictEqual(leaf.pulledInBy, ['pkg-a'])
  })

  it('audits packageManager field from package.json', async () => {
    const pkg = {
      name: 'test-project',
      license: 'MIT',
      dependencies: { 'pkg-a': '^1.0.0' },
      packageManager: 'yarn@4.5.3',
    }
    const filePath = join(tmpDir, 'package.json')
    writeFileSync(filePath, JSON.stringify(pkg))

    // yarn exists on npm, so mock it
    const fetcher = createMockFetch(['pkg-a', 'yarn'])
    const report = await auditProject(filePath, { fetcher })

    assert.ok(report.packageManagerAudit, 'Expected packageManagerAudit')
    assert.strictEqual(report.packageManagerAudit.name, 'yarn')
  })

  it('skips packageManager audit when field not present', async () => {
    const pkg = {
      name: 'test-project',
      license: 'MIT',
      dependencies: { 'pkg-a': '^1.0.0' },
    }
    const filePath = join(tmpDir, 'package.json')
    writeFileSync(filePath, JSON.stringify(pkg))

    const fetcher = createMockFetch(['pkg-a'])
    const report = await auditProject(filePath, { fetcher })

    assert.strictEqual(report.packageManagerAudit, undefined)
  })

  it('says the audit is incomplete when npm does not answer, instead of calling it clean', async () => {
    writeFileSync(join(tmpDir, 'package.json'), JSON.stringify({ name: 't', license: 'MIT', dependencies: { 'pkg-a': '^1.0.0', 'my-private': '^1.0.0' } }))
    writeFileSync(join(tmpDir, 'package-lock.json'), JSON.stringify({ lockfileVersion: 3, packages: {
      '': { dependencies: { 'pkg-a': '^1.0.0', 'my-private': '^1.0.0' } },
      'node_modules/pkg-a': { version: '1.0.0' }, 'node_modules/my-private': { version: '1.0.0' }, 'node_modules/deep': { version: '2.0.0' },
    } }))
    const inner = createMockFetch(['pkg-a'])
    const down = ((input: string | URL | Request, init?: RequestInit) => /security\/advisories|api\.github\.com/.test(String(input))
      ? Promise.resolve({ ok: false, status: 403 } as Response) : inner(input, init)) as FetchFn
    const report = await auditProject(join(tmpDir, 'package.json'), { fetcher: down })
    // A private package is not on npm: nothing to look up, so it does not make the audit incomplete
    assert.deepEqual(report.unchecked, ['pkg-a', 'deep'])
    assert.deepEqual(report.notFound, ['my-private'])
    // and nobody looked at it, so it is not counted as clean either
    assert.equal(report.clean, 0)
    assert.ok(report.warnings?.some(w => w.includes('incomplete, not clean')))
    clearCache()
    const fine = await auditProject(join(tmpDir, 'package.json'), { fetcher: inner })
    assert.equal(fine.unchecked, undefined)
    assert.equal(fine.clean, 1)
    assert.ok(fine.warnings?.some(w => /no public package called my-private/.test(w)))
  })

  it('never calls known malware or a made-up name clean', async () => {
    const bad = `event-stream@${['3', '3', '6'].join('.')}`
    const report = await auditBulk([bad, 'zz-made-up', 'pkg-a', 'pkg-a@1.0.0'], { fetcher: createMockFetch(['pkg-a']) })
    assert.equal(report.total, 4)
    assert.equal(report.clean, 2)
    assert.equal(report.vulnerable, 1)
    assert.equal(report.summary.critical, 1)
    assert.deepEqual(report.notFound, ['zz-made-up'])
    assert.match(report.results[0].warnings[0], /^KNOWN MALICIOUS/)
  })

  it('finds known malware deep in the lock file with its own list, even when npm does not report it', async () => {
    writeFileSync(join(tmpDir, 'package.json'), JSON.stringify({ name: 't', license: 'MIT', dependencies: { 'pkg-a': '^1.0.0' } }))
    writeFileSync(join(tmpDir, 'package-lock.json'), JSON.stringify({ lockfileVersion: 3, packages: {
      '': { dependencies: { 'pkg-a': '^1.0.0' } }, 'node_modules/pkg-a': { version: '1.0.0' }, 'node_modules/event-stream': { version: ['3', '3', '6'].join('.') },
    } }))
    const report = await auditProject(join(tmpDir, 'package.json'), { fetcher: createMockFetch(['pkg-a']) })
    assert.equal(report.summary.critical, 1)
    assert.equal(report.transitiveSummary?.details[0].name, 'event-stream')
  })
})
