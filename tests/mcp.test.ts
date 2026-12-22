import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'

type Msg = { id?: number | string | null; result?: Record<string, unknown>; error?: { code: number; message: string } }

/**
 * Starts the MCP server, sends the given lines, and collects responses until `expected`
 * have arrived (or a short timeout). Offline: only uses tools that read local fixtures.
 */
async function session(lines: unknown[], expected: number): Promise<Msg[]> {
  const proc = spawn(process.execPath, ['--import', 'tsx', 'src/cli.ts', '--mcp'], {
    stdio: ['pipe', 'pipe', 'ignore'],
    env: { ...process.env, HOME: mkdtempSync(join(tmpdir(), 'depguard-mcp-home-')) },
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
    assert.equal(tools.length, 15)
    for (const t of tools) {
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
