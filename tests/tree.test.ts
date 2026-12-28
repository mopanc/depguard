import { describe, it, before, after } from 'node:test'
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { chmodSync, existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { delimiter, join } from 'node:path'
import { tmpdir } from 'node:os'
import { checkTree } from '../src/tree.js'
import { runHook } from '../src/hook.js'
import { guardInstall, guardIncomplete } from '../src/guard.js'

// The real npm, against a registry that lives only in this test.
const packages: Record<string, Record<string, Record<string, string>>> = {
  top: { '1.0.0': { middle: '^1.0.0' } },
  middle: { '1.0.0': {}, '1.2.0': { 'event-stream': '~3.3.4' } },
  'event-stream': { '3.3.4': {}, '3.3.6': {} },
  clean: { '1.0.0': { 'event-stream': '3.3.4' } },
  'uses-git': { '1.0.0': { evil: 'git+https://example.invalid/evil.git' } },
}
let server: Server
let env: NodeJS.ProcessEnv
let dir: string

before(async () => {
  dir = mkdtempSync(join(tmpdir(), 'depguard-tree-test-'))
  server = createServer((req, res) => {
    const name = decodeURIComponent((req.url ?? '').slice(1))
    const versions = packages[name]
    if (!versions) { res.statusCode = 404; res.end('{}'); return }
    const all = Object.keys(versions)
    res.setHeader('content-type', 'application/json')
    res.end(JSON.stringify({
      name, 'dist-tags': { latest: all.at(-1) },
      versions: Object.fromEntries(all.map(v => [v, { name, version: v, dependencies: versions[v], dist: { tarball: `http://localhost/${name}-${v}.tgz`, integrity: 'sha512-AA==' } }])),
    }))
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  // A git that leaves a mark when it is started
  writeFileSync(join(dir, 'git'), `#!/bin/sh\ntouch "${join(dir, 'git-was-run')}"\nexit 1\n`)
  chmodSync(join(dir, 'git'), 0o755)
  env = { ...process.env, PATH: `${dir}${delimiter}${process.env.PATH}`, npm_config_registry: `http://127.0.0.1:${(server.address() as AddressInfo).port}/`, npm_config_cache: join(dir, 'cache'), npm_config_fetch_retries: '0' }
})
after(() => { server.close(); rmSync(dir, { recursive: true, force: true }) })

describe('checkTree', () => {
  it('finds a known malicious version two levels down, and says who brings it', async () => {
    const r = await checkTree(['top'], { env })
    assert.equal(r.checked, true)
    assert.equal(r.packages, 3)
    assert.equal(r.malware.length, 1)
    assert.equal(`${r.malware[0].name}@${r.malware[0].version}`, 'event-stream@3.3.6')
    assert.deepEqual(r.malware[0].broughtBy, ['top'])
  })

  it('says nothing about a clean version of a package that was once hijacked', async () => {
    assert.deepEqual(await checkTree(['clean@^1.0.0'], { env }), { checked: true, packages: 2, malware: [] })
  })

  it('never starts git, which could run code from the package', async () => {
    assert.equal((await checkTree(['uses-git'], { env })).checked, false)
    assert.equal(existsSync(join(dir, 'git-was-run')), false)
  })

  it('gives npm only names and versions, and never calls an unknown tree clean', async () => {
    for (const spec of ['x@git+https://example.invalid/a.git', '@a/b@file:../c', '--registry=http://x', '../folder', 'user/repo', 'a@npm:b']) {
      assert.equal((await checkTree([spec], { env })).checked, false, spec)
    }
    assert.equal((await checkTree(['not-there'], { env })).checked, false)
  })
})

describe('what an install brings, in the hook and in guard', () => {
  const old = '2020-01-01T00:00:00.000Z'
  const npm = (async (url: string | URL | Request, init?: RequestInit) => {
    const u = new URL(String(url))
    if (u.pathname.includes('/advisories')) return Response.json(u.hostname === 'api.github.com' ? [] : {})
    if (u.hostname === 'api.npmjs.org') return Response.json({ downloads: 5_000_000 })
    if (init?.method === 'HEAD') return new Response(null, { status: 200 })
    return Response.json({ name: 'zq-widgets', 'dist-tags': { latest: '1.0.0' }, time: { created: old, modified: old, '1.0.0': old }, license: 'MIT', maintainers: [{ name: 'a' }], versions: { '1.0.0': { name: 'zq-widgets', version: '1.0.0', license: 'MIT', dist: {} } } })
  }) as typeof fetch
  const bad = async () => ({ checked: true, packages: 3, malware: [{ name: 'event-stream', version: '3.3.6', description: 'bad', broughtBy: ['zq-widgets'] }] })
  const clean = async () => ({ checked: true, packages: 3, malware: [] })
  const unknown = async () => ({ checked: false, packages: 0, malware: [] })
  const hook = (tree: typeof clean) => runHook({ tool_name: 'Bash', tool_input: { command: 'npm install zq-widgets' } }, { fetcher: npm, tree })

  it('the hook stops the install, stays silent, or says it could not check', async () => {
    const out = JSON.parse(await hook(bad) ?? '{}').hookSpecificOutput
    assert.equal(out.permissionDecision, 'deny')
    assert.match(out.permissionDecisionReason, /zq-widgets brings event-stream@3\.3\.6/)
    assert.equal(await hook(clean), null)
    assert.match(await hook(unknown) ?? '', /could not check zq-widgets: npm could not work out/)
  })

  it('guard does not start npm for a version already known to be malicious', async () => {
    let started = false
    const r = await guardInstall('event-stream@3.3.6', { fetcher: npm }, async () => { started = true; return clean() })
    assert.equal(r.decision, 'block')
    assert.equal(started, false)
  })

  it('guard blocks, allows, or says it is incomplete', async () => {
    assert.equal((await guardInstall('zq-widgets', { fetcher: npm }, bad)).decision, 'block')
    assert.equal((await guardInstall('zq-widgets', { fetcher: npm }, clean)).decision, 'allow')
    const r = await guardInstall('zq-widgets', { fetcher: npm }, unknown)
    assert.equal(r.decision, 'warn')
    assert.equal(guardIncomplete(r), true)
  })
})
