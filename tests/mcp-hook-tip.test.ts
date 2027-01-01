import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { hookTip, isClaudeCodeClient, isHookInstalled, hookCommand } from '../src/hook.js'

type Msg = { id?: number; result?: { content?: Array<{ type: string; text: string }> } }

// No network in tests: every fetch fails, so guard answers from the bundled database.
const OFFLINE_FETCH = 'data:text/javascript,globalThis.fetch=()=>Promise.reject(new TypeError("offline in tests"))'

async function session(clientName: string, home: string, guardCalls: number): Promise<Msg[]> {
  const proc = spawn(process.execPath, ['--import', 'tsx', '--import', OFFLINE_FETCH, 'src/cli.ts', '--mcp'], {
    stdio: ['pipe', 'pipe', 'ignore'],
    env: { ...process.env, HOME: home, USERPROFILE: home, DEPGUARD_OFFLINE: '1', DEPGUARD_ALL_TOOLS: '' },
  })
  const out: Msg[] = []
  let buf = ''
  const expected = 1 + guardCalls
  const done = new Promise<void>(resolve => {
    const timer = setTimeout(resolve, 30_000)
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
  const send = (m: unknown) => proc.stdin.write(JSON.stringify(m) + '\n')
  send({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: clientName, version: '2.0.0' } } })
  for (let i = 0; i < guardCalls; i++) {
    send({ jsonrpc: '2.0', id: 10 + i, method: 'tools/call', params: { name: 'depguard_guard', arguments: { name: 'event-stream@3.3.6' } } })
  }
  await done
  proc.kill()
  return out.filter(m => typeof m.id === 'number' && m.id >= 10).sort((a, b) => (a.id ?? 0) - (b.id ?? 0))
}

const tipOf = (m: Msg) => m.result?.content?.slice(1).map(c => c.text).join('') ?? ''

function withHome<T>(fn: (home: string) => Promise<T>): Promise<T> {
  const home = mkdtempSync(join(tmpdir(), 'depguard-tip-home-'))
  return fn(home).finally(() => rmSync(home, { recursive: true, force: true }))
}

describe('MCP: hook tip in Claude Code', () => {
  it('the first guard answer carries the tip, the second does not', () => withHome(async home => {
    const [first, second] = await session('claude-code', home, 2)
    assert.ok(first?.result?.content?.[0]?.text.includes('"decision":"block"'), 'the guard result itself is unchanged and first')
    assert.match(tipOf(first), /hook install/)
    assert.match(tipOf(first), /Do not run it unless the user agrees/)
    assert.equal(second?.result?.content?.length, 1, 'once per session')
  }))

  it('no tip when the hook is already installed', () => withHome(async home => {
    mkdirSync(join(home, '.claude'), { recursive: true })
    writeFileSync(join(home, '.claude', 'settings.json'), JSON.stringify({ hooks: { PreToolUse: [{ matcher: 'Bash', hooks: [{ type: 'command', command: hookCommand('1.20.0') }] }] } }))
    const [first] = await session('claude-code', home, 1)
    assert.equal(first?.result?.content?.length, 1)
  }))

  it('no tip in other clients', () => withHome(async home => {
    const [first] = await session('cursor', home, 1)
    assert.equal(first?.result?.content?.length, 1)
  }))
})

describe('hook helpers', () => {
  it('isClaudeCodeClient matches Claude Code only', () => {
    assert.equal(isClaudeCodeClient('claude-code'), true)
    assert.equal(isClaudeCodeClient('Claude Code'), true)
    assert.equal(isClaudeCodeClient('claude-ai'), false)
    assert.equal(isClaudeCodeClient('cursor'), false)
    assert.equal(isClaudeCodeClient(undefined), false)
    assert.equal(isClaudeCodeClient('not-claude-code'), false)
  })

  it('isHookInstalled looks at user, project and local settings', () => {
    const home = mkdtempSync(join(tmpdir(), 'depguard-tip-'))
    const cwd = mkdtempSync(join(tmpdir(), 'depguard-tip-proj-'))
    try {
      assert.equal(isHookInstalled(home, cwd), false)
      mkdirSync(join(cwd, '.claude'), { recursive: true })
      writeFileSync(join(cwd, '.claude', 'settings.local.json'), JSON.stringify({ hooks: { PreToolUse: [{ hooks: [{ command: hookCommand('1.20.0') }] }] } }))
      assert.equal(isHookInstalled(home, cwd), true)
      rmSync(join(cwd, '.claude', 'settings.local.json'))
      writeFileSync(join(cwd, '.claude', 'settings.json'), '{ not json, but names depguard-cli@1.20.0 hook }')
      assert.equal(isHookInstalled(home, cwd), true, 'a hook command in the file is enough, even if the JSON is broken')
    } finally {
      rmSync(home, { recursive: true, force: true })
      rmSync(cwd, { recursive: true, force: true })
    }
  })

  it('the tip names the exact version and how to undo it', () => {
    const tip = hookTip('9.9.9')
    assert.match(tip, /depguard-cli@9\.9\.9 hook install/)
    assert.match(tip, /hook uninstall/)
    assert.ok(tip.length < 400, `tip costs context: ${tip.length} chars`)
  })
})

describe('Claude Code plugin', () => {
  it('pins the published version and runs the same hook command as hook install', async () => {
    const { readFileSync } = await import('node:fs')
    const { DEPGUARD_VERSION } = await import('../src/version.js')
    const read = (p: string) => JSON.parse(readFileSync(p, 'utf8'))
    assert.equal(read('plugin/.claude-plugin/plugin.json').version, DEPGUARD_VERSION)
    assert.equal(read('plugin/hooks/hooks.json').hooks.PreToolUse[0].hooks[0].command, hookCommand(DEPGUARD_VERSION))
    const mcp = read('plugin/.mcp.json').mcpServers.depguard
    assert.deepEqual(mcp.args, ['-y', `depguard-cli@${DEPGUARD_VERSION}`, '--mcp'])
    assert.equal(mcp.env.DEPGUARD_PLUGIN, '1')
    assert.equal(read('.claude-plugin/marketplace.json').plugins[0].source, './plugin')
  })

  it('user settings follow CLAUDE_CONFIG_DIR, like Claude Code', async () => {
    const { settingsPath } = await import('../src/hook.js')
    const { homedir } = await import('node:os')
    const saved = process.env.CLAUDE_CONFIG_DIR
    try {
      process.env.CLAUDE_CONFIG_DIR = '/tmp/some-claude-config'
      assert.equal(settingsPath('user'), join('/tmp/some-claude-config', 'settings.json'))
      assert.equal(settingsPath('user', '/x', '/explicit-home'), join('/explicit-home', '.claude', 'settings.json'), 'explicit home wins')
      delete process.env.CLAUDE_CONFIG_DIR
      assert.equal(settingsPath('user'), join(homedir(), '.claude', 'settings.json'))
    } finally {
      if (saved === undefined) delete process.env.CLAUDE_CONFIG_DIR
      else process.env.CLAUDE_CONFIG_DIR = saved
    }
  })

  it('an enabled depguard plugin counts as the hook being installed', () => {
    const home = mkdtempSync(join(tmpdir(), 'depguard-tip-'))
    const cwd = mkdtempSync(join(tmpdir(), 'depguard-tip-proj-'))
    try {
      mkdirSync(join(home, '.claude'), { recursive: true })
      writeFileSync(join(home, '.claude', 'settings.json'), JSON.stringify({ enabledPlugins: { 'depguard@depguard': false } }))
      assert.equal(isHookInstalled(home, cwd), false, 'disabled plugin')
      writeFileSync(join(home, '.claude', 'settings.json'), JSON.stringify({ enabledPlugins: { 'depguard@depguard': true } }))
      assert.equal(isHookInstalled(home, cwd), true)
    } finally {
      rmSync(home, { recursive: true, force: true })
      rmSync(cwd, { recursive: true, force: true })
    }
  })

  it('no tip from the server the plugin starts', () => withHome(async home => {
    process.env.DEPGUARD_PLUGIN = '1'
    try {
      const [first] = await session('claude-code', home, 1)
      assert.equal(first?.result?.content?.length, 1)
    } finally {
      delete process.env.DEPGUARD_PLUGIN
    }
  }))
})
