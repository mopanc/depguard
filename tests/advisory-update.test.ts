import { describe, it, beforeEach, afterEach } from 'node:test'
import assert from 'node:assert/strict'
import { generateKeyPairSync, sign, createHash } from 'node:crypto'
import { mkdtempSync, rmSync, readFileSync, writeFileSync, existsSync, mkdirSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { execFileSync } from 'node:child_process'
import {
  verifySignature,
  pickDelta,
  parseIndex,
  readVerifiedUpdate,
  refreshAdvisoryUpdate,
  updatesDisabled,
  ADVISORY_UPDATE_PUBLIC_KEYS,
  CHECK_INTERVAL_MS,
  FAILURE_BACKOFF_MS,
  type DeltaEntry,
} from '../src/advisory-update.js'
import {
  initAdvisoryUpdates,
  resetAdvisoryUpdates,
  getDBVersions,
  getCompromisedIncidents,
  isVersionCompromised,
} from '../src/advisory-db.js'
// @ts-expect-error plain .mjs build script without types
import { computeDelta, buildUpdate } from '../scripts/build-advisory-update.mjs'
import { assertNotShrunk, lostEntries } from '../scripts/check-db-shrink.mjs'

const BASE_URL = 'https://updates.test/'

function keypair() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519')
  return { pub: publicKey.export({ type: 'spki', format: 'pem' }).toString(), privateKey }
}

const signer = keypair()
const other = keypair()

interface Site {
  files: Map<string, Buffer>
  requests: string[]
}

/** Build a signed update the way the CI does, served from an in-memory "site". */
function makeSite(opts: {
  version?: string
  generatedAt?: string
  base?: string
  packages?: Record<string, unknown>
  removed?: string[]
  exceptions?: unknown
  key?: ReturnType<typeof keypair>['privateKey']
} = {}): Site {
  const version = opts.version ?? '2099-01-01'
  const base = opts.base ?? '2000-01-01'
  const delta = Buffer.from(JSON.stringify({ format: 1, base, version, packages: opts.packages ?? {}, removed: opts.removed ?? [] }))
  const entry: DeltaEntry = {
    base,
    file: `delta-${base}.json`,
    sha256: createHash('sha256').update(delta).digest('hex'),
    bytes: delta.length,
    packages: 1,
  }
  const index = Buffer.from(JSON.stringify({
    format: 1,
    version,
    generatedAt: opts.generatedAt ?? '2099-01-01T06:00:00.000Z',
    ...(opts.exceptions !== undefined ? { exceptions: opts.exceptions } : {}),
    deltas: [entry],
  }))
  const sig = Buffer.from(sign(null, index, opts.key ?? signer.privateKey).toString('base64'))
  return {
    files: new Map([['index.json', index], ['index.json.sig', sig], [entry.file, delta]]),
    requests: [],
  }
}

function fetcherFor(site: Site | null): typeof fetch {
  return (async (url: string | URL) => {
    const path = String(url).slice(BASE_URL.length)
    site?.requests.push(path)
    const body = site?.files.get(path)
    if (!site) throw new TypeError('fetch failed')
    if (!body) return new Response('not found', { status: 404 })
    return new Response(new Uint8Array(body), { status: 200 })
  }) as typeof fetch
}

let dir: string
const savedEnv = { ...process.env }

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'depguard-update-'))
  delete process.env.DEPGUARD_OFFLINE
  delete process.env.DEPGUARD_NO_UPDATE
})

afterEach(() => {
  rmSync(dir, { recursive: true, force: true })
  process.env = { ...savedEnv }
  resetAdvisoryUpdates()
})

const opts = (site: Site | null, extra: Record<string, unknown> = {}) => ({
  dir, baseUrl: BASE_URL, publicKeys: [signer.pub], fetcher: fetcherFor(site), ...extra,
})

describe('advisory-update: signature', () => {
  it('accepts a signature by a listed key and rejects anything else', () => {
    const data = Buffer.from('hello')
    const sig = sign(null, data, signer.privateKey).toString('base64')
    assert.equal(verifySignature(data, sig, [signer.pub]), true)
    assert.equal(verifySignature(data, sig, [other.pub, signer.pub]), true, 'any listed key may sign (rotation)')
    assert.equal(verifySignature(data, sig, [other.pub]), false)
    assert.equal(verifySignature(Buffer.from('hellO'), sig, [signer.pub]), false)
    assert.equal(verifySignature(data, 'AAAA', [signer.pub]), false, 'wrong length')
    assert.equal(verifySignature(data, sig, ['not a key']), false)
    assert.equal(verifySignature(data, sig, []), false)
  })

  it('ships exactly one valid Ed25519 public key', () => {
    assert.equal(ADVISORY_UPDATE_PUBLIC_KEYS.length, 1)
    const data = Buffer.from('x')
    // A real key parses; the check is that verification runs (and fails) instead of erroring out.
    assert.equal(verifySignature(data, Buffer.alloc(64).toString('base64'), ADVISORY_UPDATE_PUBLIC_KEYS), false)
    assert.match(ADVISORY_UPDATE_PUBLIC_KEYS[0], /^-----BEGIN PUBLIC KEY-----\n[A-Za-z0-9+/=]+\n-----END PUBLIC KEY-----\n?$/)
  })
})

describe('advisory-update: pickDelta', () => {
  const d = (base: string) => ({ base, file: `delta-${base}.json`, sha256: '0'.repeat(64), bytes: 1, packages: 1 })
  const deltas = [d('2026-12-21'), d('2026-10-15'), d('2026-12-23')]

  it('picks the newest base not newer than the bundled database', () => {
    assert.equal(pickDelta(deltas, '2026-12-23')?.base, '2026-12-23')
    assert.equal(pickDelta(deltas, '2026-12-22')?.base, '2026-12-21')
    assert.equal(pickDelta(deltas, '2026-11-01')?.base, '2026-10-15')
  })

  it('falls back to the oldest base for an install older than every base', () => {
    assert.equal(pickDelta(deltas, '2026-01-01')?.base, '2026-10-15')
  })

  it('returns null without deltas', () => {
    assert.equal(pickDelta([], '2026-12-23'), null)
  })
})

describe('advisory-update: parseIndex', () => {
  it('rejects path traversal in delta file names', () => {
    const bad = { format: 1, version: '2099-01-01', generatedAt: '2099-01-01T00:00:00Z', deltas: [{ base: '2000-01-01', file: '../../evil.json', sha256: '0'.repeat(64), bytes: 1, packages: 1 }] }
    assert.equal(parseIndex(Buffer.from(JSON.stringify(bad))), null)
  })

  it('rejects an unknown format', () => {
    assert.equal(parseIndex(Buffer.from(JSON.stringify({ format: 2, version: '2099-01-01', generatedAt: '2099-01-01T00:00:00Z', deltas: [] }))), null)
  })
})

describe('advisory-update: refresh and read', () => {
  it('fetches, verifies and caches a signed update', async () => {
    const site = makeSite({ packages: { 'evil-pkg': { severity: 'critical', incidents: [{ version: '1.0.0', date: '2099-01-01', cve: 'GHSA-test' }] } } })
    assert.equal(await refreshAdvisoryUpdate('2000-01-01', opts(site)), 'updated')
    const u = readVerifiedUpdate('2000-01-01', { dir, publicKeys: [signer.pub] })
    assert.ok(u?.delta)
    assert.ok('evil-pkg' in u.delta.packages)
  })

  it('does not fetch again within the check interval', async () => {
    const site = makeSite()
    let now = 1_000_000
    assert.equal(await refreshAdvisoryUpdate('2000-01-01', opts(site, { now: () => now })), 'updated')
    site.requests.length = 0
    now += CHECK_INTERVAL_MS - 1
    assert.equal(await refreshAdvisoryUpdate('2000-01-01', opts(site, { now: () => now })), 'fresh')
    assert.deepEqual(site.requests, [])
    now += 2
    assert.equal(await refreshAdvisoryUpdate('2000-01-01', opts(site, { now: () => now })), 'unchanged')
    assert.deepEqual(site.requests.sort(), ['index.json', 'index.json.sig'], 'delta already cached, not downloaded again')
  })

  it('checks again at once when the bundled database changes (depguard upgraded)', async () => {
    const site = makeSite()
    assert.equal(await refreshAdvisoryUpdate('2000-01-01', opts(site)), 'updated')
    assert.notEqual(await refreshAdvisoryUpdate('2000-02-01', opts(site)), 'fresh')
  })

  it('rejects an index signed by another key and keeps nothing', async () => {
    const site = makeSite({ key: other.privateKey })
    assert.equal(await refreshAdvisoryUpdate('2000-01-01', opts(site)), 'failed')
    assert.equal(existsSync(join(dir, 'index.json')), false)
    assert.equal(readVerifiedUpdate('2000-01-01', { dir, publicKeys: [signer.pub] }), null)
  })

  it('rejects a delta whose hash does not match the signed index', async () => {
    const site = makeSite()
    site.files.set('delta-2000-01-01.json', Buffer.from(JSON.stringify({ format: 1, base: '2000-01-01', version: '2099-01-01', packages: { injected: {} }, removed: [] })))
    assert.equal(await refreshAdvisoryUpdate('2000-01-01', opts(site)), 'failed')
    assert.equal(existsSync(join(dir, 'index.json')), false)
  })

  it('ignores a cache tampered with after download', async () => {
    const site = makeSite({ packages: { a: { severity: 'critical', incidents: [] } } })
    await refreshAdvisoryUpdate('2000-01-01', opts(site))
    const path = join(dir, 'delta-2000-01-01.json')
    writeFileSync(path, readFileSync(path, 'utf8').replace('"a"', '"b"'))
    assert.equal(readVerifiedUpdate('2000-01-01', { dir, publicKeys: [signer.pub] }), null)
    const idx = join(dir, 'index.json')
    writeFileSync(idx, readFileSync(idx, 'utf8').replace('2099-01-01', '2099-01-02'))
    assert.equal(readVerifiedUpdate('2000-01-01', { dir, publicKeys: [signer.pub] }), null)
  })

  it('refuses an older, validly signed index (replay)', async () => {
    let now = 1_000_000
    await refreshAdvisoryUpdate('2000-01-01', opts(makeSite({ generatedAt: '2099-01-02T06:00:00Z' }), { now: () => now }))
    now += CHECK_INTERVAL_MS + 1
    const old = makeSite({ generatedAt: '2099-01-01T06:00:00Z', packages: { stale: {} } })
    assert.equal(await refreshAdvisoryUpdate('2000-01-01', opts(old, { now: () => now })), 'failed')
    const u = readVerifiedUpdate('2000-01-01', { dir, publicKeys: [signer.pub] })
    assert.equal(u?.index.generatedAt, '2099-01-02T06:00:00Z')
  })

  it('ignores an update older than the bundled database', async () => {
    await refreshAdvisoryUpdate('2000-01-01', opts(makeSite({ version: '2001-01-01' })))
    assert.equal(readVerifiedUpdate('2002-01-01', { dir, publicKeys: [signer.pub] }), null)
  })

  it('backs off for an hour after a failure (offline machine does not wait on every run)', async () => {
    let now = 1_000_000
    assert.equal(await refreshAdvisoryUpdate('2000-01-01', opts(null, { now: () => now })), 'failed')
    const site = makeSite()
    now += FAILURE_BACKOFF_MS - 1
    assert.equal(await refreshAdvisoryUpdate('2000-01-01', opts(site, { now: () => now })), 'fresh')
    assert.deepEqual(site.requests, [])
    now += 2
    assert.equal(await refreshAdvisoryUpdate('2000-01-01', opts(site, { now: () => now })), 'updated')
  })

  // A real request holds the event loop open until the abort; a mock does not, so hold it here
  // until the test lets go. A fixed time is not enough: loading the database can take seconds on a busy machine.
  const hold = () => setInterval(() => {}, 1000)

  it('gives up at the deadline on a server that never answers', async () => {
    const keep = hold()
    const hanging = ((_url: string, init?: RequestInit) => new Promise((_resolve, reject) => {
      init?.signal?.addEventListener('abort', () => { clearInterval(keep); reject(init.signal?.reason) })
    })) as typeof fetch
    const started = Date.now()
    assert.equal(await refreshAdvisoryUpdate('2000-01-01', { ...opts(null), fetcher: hanging, timeoutMs: 100 }), 'failed')
    assert.ok(Date.now() - started < 2000, `took ${Date.now() - started} ms`)
  })

  it('initAdvisoryUpdates with a wait aborts the download at that wait', async () => {
    let aborted = false
    const keep = hold()
    const hanging = ((_url: string, init?: RequestInit) => new Promise((_resolve, reject) => {
      init?.signal?.addEventListener('abort', () => { aborted = true; reject(init.signal?.reason) })
    })) as typeof fetch
    // The wait and the abort share the deadline, so either may report first.
    assert.ok(['pending', 'failed'].includes(await initAdvisoryUpdates({ ...opts(null), fetcher: hanging, waitMs: 100 })))
    await new Promise(r => setTimeout(r, 300))
    clearInterval(keep)
    assert.equal(aborted, true, 'no request left open after the wait')
  })

  it('a 404 on the index is a failure, not a crash', async () => {
    const site = makeSite()
    site.files.delete('index.json')
    assert.equal(await refreshAdvisoryUpdate('2000-01-01', opts(site)), 'failed')
  })

  it('DEPGUARD_OFFLINE and DEPGUARD_NO_UPDATE turn it off', async () => {
    assert.equal(updatesDisabled({}), false)
    assert.equal(updatesDisabled({ DEPGUARD_OFFLINE: '0' }), false)
    assert.equal(updatesDisabled({ DEPGUARD_OFFLINE: 'false' }), false)
    assert.equal(updatesDisabled({ DEPGUARD_OFFLINE: '1' }), true)
    assert.equal(updatesDisabled({ DEPGUARD_NO_UPDATE: 'true' }), true)

    const site = makeSite()
    process.env.DEPGUARD_OFFLINE = '1'
    assert.equal(await refreshAdvisoryUpdate('2000-01-01', opts(site)), 'disabled')
    assert.deepEqual(site.requests, [])
  })
})

describe('advisory-db with updates', () => {
  // Real bundled database; the update is dated far ahead of it.
  const NEW = 'depguard-test-only-new-malware'

  it('a package flagged after the release is caught once the update is in', async () => {
    assert.equal(isVersionCompromised(NEW, '1.0.0'), false)
    const { bundled } = getDBVersions()
    const site = makeSite({
      base: bundled,
      packages: { [NEW]: { severity: 'critical', incidents: [{ version: '1.0.0', date: '2099-01-01', cve: 'GHSA-xxxx-xxxx-xxxx', origin: 'ghsa' }] } },
    })
    assert.equal(await initAdvisoryUpdates({ ...opts(site), waitMs: 5000 }), 'updated')
    assert.equal(isVersionCompromised(NEW, '1.0.0'), true)
    assert.equal(isVersionCompromised(NEW, '1.0.1'), false, 'only the listed version')
    assert.deepEqual(getDBVersions(), { bundled, current: '2099-01-01' })
  })

  it('removes packages and replaces the exception list', async () => {
    const { bundled } = getDBVersions()
    assert.ok(getCompromisedIncidents('event-stream', '3.3.6').length > 0)
    const site = makeSite({
      base: bundled,
      removed: ['event-stream'],
      exceptions: { exceptions: [] },
    })
    await initAdvisoryUpdates({ ...opts(site), waitMs: 5000 })
    assert.equal(getCompromisedIncidents('event-stream', '3.3.6').length, 0)
  })

  it('an index without a delta does not make the database look current', async () => {
    const { bundled } = getDBVersions()
    const site = makeSite({ base: bundled })
    const index = JSON.parse(String(site.files.get('index.json')))
    index.deltas = []
    const raw = Buffer.from(JSON.stringify(index))
    site.files.set('index.json', raw)
    site.files.set('index.json.sig', Buffer.from(sign(null, raw, signer.privateKey).toString('base64')))
    assert.equal(await initAdvisoryUpdates({ ...opts(site), waitMs: 5000 }), 'updated')
    assert.equal(getDBVersions().current, bundled)
  })

  it('without initAdvisoryUpdates, a cached update is not used (library stays offline)', async () => {
    const site = makeSite({ packages: { [NEW]: { severity: 'critical', incidents: [{ version: '1.0.0', date: '2099-01-01', cve: null }] } } })
    await refreshAdvisoryUpdate(getDBVersions().bundled, opts(site))
    resetAdvisoryUpdates()
    assert.equal(isVersionCompromised(NEW, '1.0.0'), false)
  })

  it('an unsigned or foreign update leaves the bundled database untouched', async () => {
    const { bundled } = getDBVersions()
    const site = makeSite({ base: bundled, key: other.privateKey, removed: ['event-stream'] })
    assert.equal(await initAdvisoryUpdates({ ...opts(site), waitMs: 5000 }), 'failed')
    assert.ok(getCompromisedIncidents('event-stream', '3.3.6').length > 0)
    assert.equal(getDBVersions().current, bundled)
  })
})

describe('build-advisory-update script', () => {
  it('computeDelta covers every release that shipped the same database version', () => {
    const a = { x: { severity: 'critical', incidents: [] }, gone: { severity: 'low', incidents: [] } }
    const b = { x: { severity: 'high', incidents: [] } }
    const current = { x: { severity: 'high', incidents: [] }, y: { severity: 'critical', incidents: [] } }
    const delta = computeDelta([a, b], current)
    assert.deepEqual(Object.keys(delta.packages).sort(), ['x', 'y'], 'x changed since a, though not since b')
    assert.deepEqual(delta.removed, ['gone'])
  })

  it('stops when the malware database loses entries, however they are lost', () => {
    const entry = (...versions: string[]) => ({ severity: 'critical', incidents: versions.map(version => ({ version })) })
    const before = Object.fromEntries(Array.from({ length: 30 }, (_, i) => [`p${i}`, entry('1.0.0', '1.0.1')]))
    assert.deepEqual(lostEntries(before, { ...before, extra: entry('1.0.0') }), [], 'growing is fine')
    assert.deepEqual(lostEntries(before, { ...before, p1: entry('1.0.0'), p2: entry('1.0.0', '') }), ['p1', 'p2'])
    const few = Object.fromEntries(Object.entries(before).slice(20))
    assert.equal(assertNotShrunk(before, few, { allow: false }).length, 20)
    const half = Object.fromEntries(Object.entries(before).slice(21))
    assert.throws(() => assertNotShrunk(before, half, { allow: false }), /lost 21 entries/)
    assert.throws(() => assertNotShrunk(before, {}, { allow: false }), /lost 30 entries/)
    assert.equal(assertNotShrunk(before, {}, { allow: true }).length, 30)
  })

  it('does not sign an update that lost entries since the newest release', () => {
    const repo = mkdtempSync(join(tmpdir(), 'depguard-build-'))
    try {
      const g = (...args: string[]) => execFileSync('git', args, { cwd: repo, stdio: 'pipe' })
      const db = (version: string, n: number) => {
        mkdirSync(join(repo, 'src', 'data'), { recursive: true })
        const packages = Object.fromEntries(Array.from({ length: n }, (_, i) => [`p${i}`, { compromised: true, severity: 'critical', incidents: [{ version: '1.0.0' }] }]))
        writeFileSync(join(repo, 'src', 'data', 'advisory-db.json'), JSON.stringify({ version, packages }))
        writeFileSync(join(repo, 'src', 'data', 'advisory-db-exceptions.json'), JSON.stringify({ exceptions: [] }))
      }
      g('init', '-q')
      for (const [k, v] of [['user.email', 'test@example.invalid'], ['user.name', 'test'], ['tag.gpgSign', 'false'], ['commit.gpgSign', 'false']]) g('config', k, v)
      db('2026-01-01', 40)
      g('add', '-A'); g('commit', '-q', '-m', 'base'); g('tag', '-a', 'v1.0.0', '-m', 'v1.0.0')
      db('2026-01-02', 5)
      const out = join(repo, 'out')
      assert.throws(() => buildUpdate({ root: repo, outDir: out, signingKeyPem: null }), /lost 35 entries/)
      assert.equal(existsSync(out), false)
    } finally {
      rmSync(repo, { recursive: true, force: true })
    }
  })

  it('refuses to build from a checkout without release tags (shallow CI checkout)', () => {
    const repo = mkdtempSync(join(tmpdir(), 'depguard-build-'))
    try {
      mkdirSync(join(repo, 'src', 'data'), { recursive: true })
      writeFileSync(join(repo, 'src', 'data', 'advisory-db.json'), JSON.stringify({ version: '2026-01-02', packages: {} }))
      writeFileSync(join(repo, 'src', 'data', 'advisory-db-exceptions.json'), JSON.stringify({ exceptions: [] }))
      execFileSync('git', ['init', '-q'], { cwd: repo })
      assert.throws(() => buildUpdate({ root: repo, outDir: join(dir, 'site'), signingKeyPem: null }), /no release tag/)
    } finally {
      rmSync(repo, { recursive: true, force: true })
    }
  })

  it('builds a signed update from release tags that the client accepts', async () => {
    const repo = mkdtempSync(join(tmpdir(), 'depguard-build-'))
    try {
      const g = (...args: string[]) => execFileSync('git', args, { cwd: repo, stdio: 'pipe' })
      const db = (version: string, packages: Record<string, unknown>) => {
        mkdirSync(join(repo, 'src', 'data'), { recursive: true })
        writeFileSync(join(repo, 'src', 'data', 'advisory-db.json'), JSON.stringify({ version, packages }))
        writeFileSync(join(repo, 'src', 'data', 'advisory-db-exceptions.json'), JSON.stringify({ exceptions: [] }))
      }
      g('init', '-q')
      g('config', 'user.email', 'test@example.invalid')
      g('config', 'user.name', 'test')
      g('config', 'tag.gpgSign', 'false')
      g('config', 'commit.gpgSign', 'false')
      db('2026-01-01', {})
      g('add', '-A'); g('commit', '-q', '-m', 'base'); g('tag', '-a', 'v1.0.0', '-m', 'v1.0.0')
      const incident = { version: '2.0.0', type: 'supply-chain', date: '2026-01-02', cve: 'GHSA-aaaa-bbbb-cccc', description: 'Malware in fresh-malware', origin: 'ghsa' }
      db('2026-01-02', { 'fresh-malware': { compromised: true, severity: 'critical', incidents: [incident] } })

      const out = join(dir, 'site')
      const r = buildUpdate({ root: repo, outDir: out, signingKeyPem: signer.privateKey.export({ type: 'pkcs8', format: 'pem' }), now: Date.now() })
      assert.equal(r.version, '2026-01-02')
      assert.deepEqual(r.deltas.map((d: DeltaEntry) => d.base), ['2026-01-01'])
      assert.equal(r.publicKey, signer.pub)

      const site: Site = { files: new Map(), requests: [] }
      for (const f of ['index.json', 'index.json.sig', 'delta-2026-01-01.json']) site.files.set(f, readFileSync(join(out, f)))
      assert.equal(await refreshAdvisoryUpdate('2026-01-01', { ...opts(site), dir: join(dir, 'cache') }), 'updated')
      const u = readVerifiedUpdate('2026-01-01', { dir: join(dir, 'cache'), publicKeys: [signer.pub] })
      assert.deepEqual(u?.delta?.packages, { 'fresh-malware': { severity: 'critical', incidents: [{ version: '2.0.0', date: '2026-01-02', cve: 'GHSA-aaaa-bbbb-cccc', origin: 'ghsa' }] } })
    } finally {
      rmSync(repo, { recursive: true, force: true })
    }
  })
})
