import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawn, spawnSync } from 'node:child_process'
import { mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

type Msg = { id: number | string | null; result?: Record<string, unknown>; error?: { message: string } }
const pause = (ms: number) => new Promise(resolve => setTimeout(resolve, ms))
const alive = (pid: number) => { try { process.kill(pid, 0); return true } catch { return false } }
async function until(ok: () => boolean, what: string) {
  for (let i = 0; i < 200; i++) { if (ok()) return; await pause(50) }
  assert.fail(`waited 10 s for: ${what}`)
}

function start(idleMs: number) {
  const home = mkdtempSync(join(tmpdir(), 'depguard-host-'))
  const proc = spawn(process.execPath, ['--import', 'tsx', 'src/cli.ts', '--mcp'], {
    stdio: ['pipe', 'pipe', 'pipe'],
    env: { ...process.env, HOME: home, DEPGUARD_NO_UPDATE: '1', DEPGUARD_MCP_IDLE_MS: String(idleMs) },
  })
  const got: Msg[] = []
  let buf = '', err = ''
  proc.stderr.on('data', (d: Buffer) => { err += d })
  proc.stdout.on('data', (d: Buffer) => {
    const lines = (buf + d).split('\n')
    buf = lines.pop() ?? ''
    got.push(...lines.map(l => JSON.parse(l) as Msg))
  })
  let id = 0
  const send = (method: string, params: object = {}) => { proc.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id: ++id, method, params })}\n`); return id }
  const ask = async (method: string, params: object = {}) => {
    const mine = send(method, params)
    await until(() => got.some(m => m.id === mine), `the answer to ${method}`)
    return got.find(m => m.id === mine) as Msg
  }
  // tsx may start a helper of its own (esbuild): only the worker runs mcp.ts
  const workers = () => spawnSync('ps', ['-A', '-o', 'pid=,ppid=,command='], { encoding: 'utf8' }).stdout.split('\n')
    .map(l => l.trim().split(/\s+/)).filter(p => p[1] === String(proc.pid) && /mcp\.ts/.test(p.join(' '))).map(p => Number(p[0]))
  return { proc, home, got, send, ask, workers, stderr: () => err }
}
const hello = { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'claude-code', version: '1' } }

describe('mcp host', { skip: process.platform === 'win32' }, () => {
  it('lets the worker go when idle, and starts another without the client noticing', async () => {
    const s = start(300)
    await s.ask('initialize', hello)
    const [first] = s.workers()
    assert.ok(first)
    await until(() => !alive(first), 'the idle worker to end')
    assert.deepEqual((await s.ask('ping')).result, {})
    assert.deepEqual(s.workers(), [], 'a ping needs no worker')
    assert.ok(Array.isArray((await s.ask('tools/list')).result?.tools))
    const call = await s.ask('tools/call', { name: 'depguard_audit_workspace', arguments: { path: s.home } })
    assert.ok(call.result?.content)
    assert.deepEqual(s.got.map(m => m.id), [1, 2, 3, 4], 'the repeated initialize stays inside')
    assert.equal(s.stderr().match(/depguard v/g)?.length, 1, 'one banner per session')
    s.proc.kill()
  })

  it('says that nothing was checked when the worker dies, and works again', async () => {
    const s = start(60_000)
    await s.ask('initialize', hello)
    const [pid] = s.workers()
    process.kill(pid, 'SIGSTOP')
    const id = s.send('tools/call', { name: 'depguard_audit_workspace', arguments: { path: s.home } })
    await pause(200)
    process.kill(pid, 'SIGKILL')
    await until(() => s.got.some(m => m.id === id), 'an answer for the lost question')
    assert.match(s.got.find(m => m.id === id)?.error?.message ?? '', /nothing was checked/)
    assert.ok((await s.ask('tools/list')).result)
    s.proc.kill()
  })

  it('answers what is open and ends when the client closes, leaving no process', async () => {
    const s = start(60_000)
    s.send('initialize', hello)
    const id = s.send('tools/list')
    s.proc.stdin.end()
    await until(() => s.proc.exitCode !== null, 'the server to end')
    assert.ok(s.got.find(m => m.id === id)?.result)

    const killed = start(60_000)
    await killed.ask('initialize', hello)
    const [pid] = killed.workers()
    killed.proc.kill('SIGKILL')
    await until(() => !alive(pid), 'the worker to end after its host was killed')
  })
})
