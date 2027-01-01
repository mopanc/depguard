import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, chmodSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { auditMcpServers, npmLaunch, findSecrets, looksLikeMcpServer, similarMcpPackages, mask } from '../src/mcp-audit.js'
import type { FetchFn } from '../src/types.js'

const DAY = 86_400_000
const iso = (daysAgo: number) => new Date(Date.now() - daysAgo * DAY).toISOString()

/** npm packuments and MCP Registry results served from memory. */
function fakeFetch(packuments: Record<string, unknown>, registry: Record<string, string[]> = {}): FetchFn {
  return (async (input: string | URL) => {
    const url = String(input)
    if (url.startsWith('https://registry.modelcontextprotocol.io/')) {
      const q = new URL(url).searchParams.get('search') ?? ''
      const servers = (registry[q] ?? []).map(id => ({ server: { packages: [{ registryType: 'npm', identifier: id }] } }))
      return new Response(JSON.stringify({ servers }), { status: 200 })
    }
    const name = decodeURIComponent(url.replace('https://registry.npmjs.org/', ''))
    const p = packuments[name]
    return p ? new Response(JSON.stringify(p), { status: 200 }) : new Response('{}', { status: 404 })
  }) as FetchFn
}

function packument(name: string, versions: Array<[string, number, Record<string, unknown>?]>, extra: Record<string, unknown> = {}) {
  const v: Record<string, unknown> = {}
  const time: Record<string, string> = {}
  for (const [ver, daysAgo, meta] of versions) {
    v[ver] = { name, version: ver, description: 'MCP server for things', _npmUser: { name: 'alice' }, ...meta }
    time[ver] = iso(daysAgo)
  }
  return { name, description: 'MCP server for things', 'dist-tags': { latest: versions[versions.length - 1][0] }, versions: v, time, ...extra }
}

function withHome(body: (home: string, project: string) => Promise<void>) {
  return async () => {
    const root = mkdtempSync(join(tmpdir(), 'depguard-mcp-audit-'))
    const home = join(root, 'home')
    const project = join(root, 'project')
    mkdirSync(home); mkdirSync(project)
    try { await body(home, project) } finally { rmSync(root, { recursive: true, force: true }) }
  }
}

const writeJson = (path: string, data: unknown) => {
  mkdirSync(join(path, '..'), { recursive: true })
  writeFileSync(path, JSON.stringify(data, null, 2))
}

describe('npmLaunch', () => {
  it('reads the package from npx, pnpm dlx, yarn dlx, bunx and cmd /c', () => {
    assert.deepEqual(npmLaunch('npx', ['-y', '@scope/server@1.2.3', '--root', '/x']), { spec: '@scope/server@1.2.3', name: '@scope/server', requested: '1.2.3', pinned: true })
    assert.equal(npmLaunch('npx', ['-y', 'server'])?.pinned, false)
    assert.equal(npmLaunch('npx', ['-y', 'server@latest'])?.pinned, false)
    assert.equal(npmLaunch('npx', ['-y', 'server@^1.2.0'])?.pinned, false)
    assert.equal(npmLaunch('/usr/local/bin/npx', ['--yes', '--registry', 'https://r', 'a@1.0.0'])?.name, 'a')
    assert.equal(npmLaunch('npx', ['-p', 'pkg@2.0.0', 'bin-name'])?.spec, 'pkg@2.0.0')
    assert.equal(npmLaunch('pnpm', ['dlx', 'x@1.0.0'])?.name, 'x')
    assert.equal(npmLaunch('yarn', ['dlx', 'x'])?.name, 'x')
    assert.equal(npmLaunch('bunx', ['x@1.0.0-beta.1'])?.pinned, true)
    assert.equal(npmLaunch('cmd', ['/c', 'npx', '-y', 'x'])?.name, 'x')
  })

  it('ignores local programs, other runners and local paths', () => {
    assert.equal(npmLaunch('node', ['server.js']), null)
    assert.equal(npmLaunch('uvx', ['mcp-server-git']), null)
    assert.equal(npmLaunch('npx', ['-y', './local']), null)
    assert.equal(npmLaunch('npx', ['-y', 'github:org/repo']), null)
    assert.equal(npmLaunch('pnpm', ['install']), null)
  })
})

describe('findSecrets', () => {
  it('finds keys by value and by name, masked', () => {
    const hits = findSecrets({
      env: { GITHUB_PERSONAL_ACCESS_TOKEN: 'ghp_' + 'a'.repeat(36), API_KEY: 'k3y-value-long-enough', DEBUG: 'true' },
      headers: { Authorization: 'Bearer abcdefghijklmnopqrstuvwxyz' },
      args: ['--api-key', 'supersecretvalue123', `--token=${'z'.repeat(20)}`],
    })
    assert.deepEqual(hits.map(h => h.where), ['env GITHUB_PERSONAL_ACCESS_TOKEN', 'env API_KEY', 'header Authorization', 'argument 2 (--api-key)', 'argument 3 (--token)'])
    for (const h of hits) assert.ok(!h.masked.includes('aaaaaaaa') && !h.masked.includes('supersecret'), h.masked)
    assert.equal(mask('ghp_' + 'a'.repeat(36)), 'ghp_… (40 characters)')
  })

  it('does not flag references, placeholders or ordinary settings', () => {
    assert.deepEqual(findSecrets({
      env: { GITHUB_TOKEN: '${GITHUB_TOKEN}', API_KEY: '${env:API_KEY}', SECRET: '${input:secret}', AUTH_MODE: 'oauth', TOKEN: '<your-token-here>', PASSWORD: 'your_password' },
      headers: { Authorization: 'Bearer ${input:token}' },
      args: ['--auth-mode', 'oauth', '--root', '/Users/me/projects'],
    }), [])
  })

  it('finds a key in a remote URL', () => {
    const hits = findSecrets({ url: 'https://mcp.example.com/sse?apiKey=abcdef1234567890xyz' })
    assert.deepEqual(hits.map(h => h.where), ['URL parameter apiKey'])
  })
})

describe('looksLikeMcpServer / similarMcpPackages', () => {
  it('recognises MCP servers by name, text, keywords or MCP library', () => {
    assert.ok(looksLikeMcpServer({ name: 'firecrawl-mcp' }))
    assert.ok(looksLikeMcpServer({ name: 'x', description: 'A Model Context Protocol server' }))
    assert.ok(looksLikeMcpServer({ name: 'x', keywords: ['mcp'] }))
    assert.ok(looksLikeMcpServer({ name: 'x', dependencies: { '@modelcontextprotocol/sdk': '^1' } }))
    assert.ok(!looksLikeMcpServer({ name: 'depguard', description: 'A CLI to check and update npm dependencies', dependencies: { chalk: '^5' } }))
  })

  it('flags lookalikes of well-known servers only', () => {
    assert.deepEqual(similarMcpPackages('@playwright/mcpp'), ['@playwright/mcp'])
    assert.deepEqual(similarMcpPackages('@playwright/mcp'), [])
    assert.deepEqual(similarMcpPackages('my-own-server'), [])
  })
})

describe('auditMcpServers', () => {
  it('reports nothing to fix for a pinned, honest server and a local program', withHome(async (home, project) => {
    writeJson(join(home, '.claude.json'), { mcpServers: {
      fs: { command: 'npx', args: ['-y', 'good-mcp@1.2.0'] },
      mine: { command: '/opt/bin/my-server', args: [] },
    } })
    const fetcher = fakeFetch({ 'good-mcp': packument('good-mcp', [['1.0.0', 400], ['1.1.0', 300], ['1.2.0', 200]]) })
    const r = await auditMcpServers({ home, projects: [project], fetcher, os: 'darwin' })
    assert.equal(r.summary.servers, 2)
    assert.equal(r.summary.high + r.summary.medium, 0)
    assert.equal(r.servers.find(s => s.name === 'fs')?.package?.resolved, '1.2.0')
  }))

  it('explains an unpinned server with the exact version to pin', withHome(async (home, project) => {
    writeJson(join(project, '.mcp.json'), { mcpServers: { ctx: { command: 'npx', args: ['-y', 'good-mcp@latest'] } } })
    const fetcher = fakeFetch({ 'good-mcp': packument('good-mcp', [['1.0.0', 400], ['1.2.0', 200]]) })
    const r = await auditMcpServers({ home, projects: [project], fetcher, os: 'darwin' })
    const f = r.servers[0].findings.find(x => x.id === 'unpinned')
    assert.ok(f)
    assert.equal(f.severity, 'medium')
    assert.match(f.fix, /change "good-mcp@latest" to "good-mcp@1\.2\.0"/)
    assert.equal(r.servers[0].scope, 'project')
  }))

  it('never says OK about a package removed from npm, or about a version range', withHome(async (home, project) => {
    writeJson(join(project, '.mcp.json'), { mcpServers: { gone: { command: 'npx', args: ['-y', 'gone-mcp'] }, range: { command: 'npx', args: ['-y', 'good-mcp@^1.0.0'] } } })
    // What npm answers for postmark-mcp since it was removed: dates and no versions
    const fetcher = fakeFetch({ 'gone-mcp': { name: 'gone-mcp', time: { created: iso(400) } }, 'good-mcp': packument('good-mcp', [['1.0.0', 400], ['1.2.0', 200]]) })
    const r = await auditMcpServers({ home, projects: [project], fetcher, os: 'darwin' })
    const [gone] = r.servers.filter(s => s.name === 'gone'), [range] = r.servers.filter(s => s.name === 'range')
    assert.deepEqual(gone.findings.map(f => [f.id, f.severity]), [['package-unpublished', 'high']])
    assert.deepEqual(range.findings.map(f => f.id), ['unpinned'])
    assert.equal(range.unchecked, true)
    assert.match(range.findings[0].fix, /The newest is 1\.2\.0/)
  }))

  it('flags a package that does not exist, without pinning advice', withHome(async (home, project) => {
    writeJson(join(home, '.cursor', 'mcp.json'), { mcpServers: { ghost: { command: 'npx', args: ['-y', 'no-such-mcp-xyz'] } } })
    const r = await auditMcpServers({ home, projects: [project], fetcher: fakeFetch({}), os: 'darwin' })
    const ids = r.servers[0].findings.map(f => f.id)
    assert.deepEqual(ids, ['package-missing'])
    assert.equal(r.servers[0].client, 'Cursor')
  }))

  it('flags a package that is not an MCP server and not in the MCP Registry', withHome(async (home, project) => {
    writeJson(join(project, '.mcp.json'), { mcpServers: { depguard: { command: 'npx', args: ['-y', 'depguard@latest'] } } })
    const other = packument('depguard', [['1.0.10', 200, { description: 'A CLI to check and update npm dependencies' }]], { description: 'A CLI to check and update npm dependencies' })
    const r = await auditMcpServers({ home, projects: [project], fetcher: fakeFetch({ depguard: other }), os: 'darwin' })
    assert.deepEqual(r.servers[0].findings.map(f => f.id), ['not-mcp-server'])
  }))

  it('accepts a package without MCP wording when the MCP Registry lists it', withHome(async (home, project) => {
    writeJson(join(project, '.mcp.json'), { mcpServers: { s: { command: 'npx', args: ['-y', 'securenow@2.0.0'] } } })
    const pkg = packument('securenow', [['2.0.0', 200, { description: 'OpenTelemetry instrumentation' }]], { description: 'OpenTelemetry instrumentation' })
    const r = await auditMcpServers({ home, projects: [project], fetcher: fakeFetch({ securenow: pkg }, { securenow: ['securenow'] }), os: 'darwin' })
    assert.equal(r.servers[0].findings.length, 0)
  }))

  it('reports a known-malicious pinned version as high, with what to rotate', withHome(async (home, project) => {
    writeJson(join(home, '.claude.json'), { mcpServers: { bad: { command: 'npx', args: ['-y', 'event-stream@3.3.6'] } } })
    const r = await auditMcpServers({ home, projects: [project], offline: true, os: 'darwin' })
    const f = r.servers[0].findings[0]
    assert.equal(f.id, 'known-malicious')
    assert.equal(f.severity, 'high')
    assert.match(f.fix, /rotate every key or token/)
  }))

  it('reports secrets masked, high in a project file, and plain HTTP remotes', withHome(async (home, project) => {
    const token = 'ghp_' + 'b'.repeat(36)
    writeJson(join(project, '.vscode', 'mcp.json'), { servers: {
      gh: { command: 'npx', args: ['-y', 'good-mcp@1.2.0'], env: { GITHUB_TOKEN: token } },
      remote: { type: 'http', url: 'http://mcp.example.com/mcp' },
      local: { type: 'http', url: 'http://localhost:3000/mcp' },
    } })
    chmodSync(join(project, '.vscode', 'mcp.json'), 0o644)
    const r = await auditMcpServers({ home, projects: [project], offline: true, os: 'darwin' })
    const gh = r.servers.find(s => s.name === 'gh')
    const secret = gh?.findings.find(f => f.id === 'plaintext-secret')
    assert.ok(secret)
    assert.equal(secret.severity, 'high')
    assert.match(secret.fix, /\$\{input:my-token\}/)
    if (process.platform !== 'win32') assert.match(secret.fix, /chmod 600/)
    assert.ok(!JSON.stringify(r).includes(token), 'the secret value must never appear in the report')
    assert.equal(r.servers.find(s => s.name === 'remote')?.findings[0]?.id, 'plain-http')
    assert.equal(r.servers.find(s => s.name === 'local')?.findings.length, 0)
  }))

  it('reads JSONC configs and VS Code settings.json', withHome(async (home, project) => {
    const dir = join(home, 'Library', 'Application Support', 'Code', 'User')
    mkdirSync(dir, { recursive: true })
    writeFileSync(join(dir, 'settings.json'), '{\n  // editor settings\n  "mcp": { "servers": { "a": { "command": "npx", "args": ["-y", "good-mcp@1.2.0"], }, }, },\n}')
    const r = await auditMcpServers({ home, projects: [project], offline: true, os: 'darwin' })
    assert.equal(r.servers.length, 1)
    assert.equal(r.servers[0].client, 'VS Code')
  }))

  it('finds nothing and does not throw when no config exists', withHome(async (home, project) => {
    const r = await auditMcpServers({ home, projects: [project], offline: true, os: 'linux' })
    assert.equal(r.servers.length, 0)
    assert.deepEqual(r.configsFound, [])
  }))
})
