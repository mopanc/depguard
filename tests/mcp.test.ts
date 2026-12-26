import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'

type Msg = { id?: number | string | null; result?: Record<string, unknown>; error?: { code: number; message: string } }

/**
 * Starts the MCP server, sends the given lines, and collects responses until `expected`
 * have arrived (or a short timeout). Offline: only uses tools that read local fixtures.
 */
async function session(lines: unknown[], expected: number, extraArgs: string[] = []): Promise<Msg[]> {
  const proc = spawn(process.execPath, ['--import', 'tsx', 'src/cli.ts', '--mcp', ...extraArgs], {
    stdio: ['pipe', 'pipe', 'ignore'],
    env: { ...process.env, DEPGUARD_ALL_TOOLS: '', HOME: mkdtempSync(join(tmpdir(), 'depguard-mcp-home-')) },
  })
  const out: Msg[] = []
  let buf = ''
  const done = new Promise<void>((resolve) => {
    const timer = setTimeout(resolve, 15_000)
    proc.stdout.on('data', (chunk: Buffer) => {
      buf += chunk.toString()
      let nl: number
      while ((nl = buf.indexOf('\n')) >= 0) {
        out.push(JSON.parse(buf.slice(0, nl)) as Msg)
        buf = buf.slice(nl + 1)
      }
      if (out.length >= expected) { clearTimeout(timer); resolve() }
    })
  })
  for (const l of lines) proc.stdin.write(JSON.stringify(l) + '\n')
  await done
  proc.kill()
  return out
}

const init = (protocolVersion?: string) => ({
  jsonrpc: '2.0', id: 1, method: 'initialize',
  params: { ...(protocolVersion ? { protocolVersion } : {}), capabilities: {}, clientInfo: { name: 'test', version: '0' } },
})

describe('mcp server', () => {
  it('echoes a supported protocol version and sends instructions', async () => {
    const [res] = await session([init('2025-06-18')], 1)
    assert.equal(res.result?.protocolVersion, '2025-06-18')
    assert.match(String(res.result?.instructions), /depguard_guard/)
  })

  it('keeps old clients on the version they asked for', async () => {
    const [res] = await session([init('2024-11-05')], 1)
    assert.equal(res.result?.protocolVersion, '2024-11-05')
  })

  it('offers its newest version when the client asks for an unknown one', async () => {
    const [res] = await session([init('1999-01-01')], 1)
    assert.equal(res.result?.protocolVersion, '2025-06-18')
  })

  it('answers ping', async () => {
    const res = await session([{ jsonrpc: '2.0', id: 7, method: 'ping' }], 1)
    assert.deepEqual(res[0], { jsonrpc: '2.0', id: 7, result: {} })
  })

  it('never answers notifications', async () => {
    const res = await session([
      { jsonrpc: '2.0', method: 'notifications/initialized' },
      { jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId: 99 } },
      { jsonrpc: '2.0', id: 2, method: 'ping' },
    ], 1)
    assert.equal(res.length, 1)
    assert.equal(res[0].id, 2)
  })

  it('lists every tool as read-only, with a title and without shouting', async () => {
    const [res] = await session([{ jsonrpc: '2.0', id: 3, method: 'tools/list' }], 1)
    const tools = res.result?.tools as Array<{ name: string; title?: string; description: string; annotations?: Record<string, unknown> }>
    assert.deepEqual(tools.map(t => t.name).sort(), [
      'depguard_audit_project', 'depguard_audit_workspace', 'depguard_exposure',
      'depguard_guard', 'depguard_mcp_audit', 'depguard_should_use',
    ])
    // The list is sent to the model every session: keep it small.
    assert.ok(JSON.stringify(tools).length < 4500, `tools/list is ${JSON.stringify(tools).length} chars`)
    for (const t of tools) {
      assert.ok(t.description.length <= 260, `${t.name} description is ${t.description.length} chars`)
      assert.ok(t.title, `${t.name} has a title`)
      assert.equal(t.annotations?.readOnlyHint, true, `${t.name} is read-only`)
      assert.equal(t.annotations?.destructiveHint, false)
      assert.doesNotMatch(t.description, /MANDATORY/)
    }
    const exposure = tools.find(t => t.name === 'depguard_exposure')
    const guard = tools.find(t => t.name === 'depguard_guard')
    assert.equal(exposure?.annotations?.openWorldHint, false)
    assert.equal(guard?.annotations?.openWorldHint, true)
  })

  it('lists all 17 tools with --all-tools', async () => {
    const [res] = await session([{ jsonrpc: '2.0', id: 3, method: 'tools/list' }], 1, ['--all-tools'])
    assert.equal((res.result?.tools as unknown[]).length, 17)
  })

  it('still runs a tool that is not listed', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'depguard-mcp-sweep-'))
    try {
      const [res] = await session([{
        jsonrpc: '2.0', id: 5, method: 'tools/call',
        params: { name: 'depguard_review', arguments: { path: dir } },
      }], 1)
      assert.equal(res.error, undefined)
      assert.ok(res.result?.content)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('reach: where a package would run, with kinds of secret but no variable names', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'depguard-mcp-reach-'))
    try {
      mkdirSync(join(dir, 'node_modules', 'a'), { recursive: true })
      writeFileSync(join(dir, 'package.json'), '{"name":"app","dependencies":{"a":"1.0.0"}}')
      writeFileSync(join(dir, 'node_modules', 'a', 'package.json'), '{"name":"a","version":"1.0.0"}')
      writeFileSync(join(dir, 'index.js'), "require('a')")
      writeFileSync(join(dir, '.env'), 'STRIPE_SECRET_KEY=bait-value-1234567890\n')
      const call = (id: number, args: object) => ({ jsonrpc: '2.0', id, method: 'tools/call', params: { name: 'depguard_reach', arguments: args } })
      const res = await session([call(1, { path: dir, name: 'a' }), call(2, { path: join(dir, 'nope') }), call(3, {})], 3)
      const byId = (id: number) => res.find(r => r.id === id)
      const text = (byId(1)?.result?.content as Array<{ text: string }>)[0].text
      const body = JSON.parse(text) as { query: { matches: Array<{ runsIn: unknown }> }; secrets: unknown }
      assert.deepEqual(body.query.matches[0].runsIn, [{ context: 'app', path: ['index.js', 'a'] }])
      assert.deepEqual(body.secrets, [{ file: '.env', kinds: 'payment (1)' }])
      assert.doesNotMatch(text, /STRIPE_SECRET_KEY|bait-value/)
      assert.equal(byId(2)?.result?.isError, true)
      assert.equal(byId(3)?.error?.code, -32602)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('returns compact JSON with a short tokenSavings', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'depguard-mcp-'))
    try {
      const [res] = await session([{
        jsonrpc: '2.0', id: 4, method: 'tools/call',
        params: { name: 'depguard_exposure', arguments: { paths: [dir], includeGlobal: false, includeCache: false } },
      }], 1)
      const text = (res.result?.content as Array<{ text: string }>)[0].text
      assert.doesNotMatch(text, /\n/)
      const body = JSON.parse(text) as { tokenSavings: Record<string, unknown> }
      assert.deepEqual(Object.keys(body.tokenSavings).sort(), ['percentSaved', 'saved'])
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('rejects a call without its required argument', async () => {
    const [res] = await session([{ jsonrpc: '2.0', id: 5, method: 'tools/call', params: { name: 'depguard_audit', arguments: {} } }], 1)
    assert.equal(res.error?.code, -32602)
  })
})
