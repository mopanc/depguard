import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { summaryLines, detectState } from '../src/start.js'
import { hookCommand } from '../src/hook.js'
import type { ExposureReport } from '../src/exposure.js'
import type { McpAuditReport } from '../src/mcp-audit.js'

const plain = (_: string, t: string) => t
const exposure = (over: Partial<ExposureReport> = {}) => ({
  scannedAt: '', dbVersion: 'x', dbSize: 1, roots: [], exposed: false, findings: [], nextSteps: [], note: '',
  stats: { lockfiles: 1, globalPackages: 0, cacheEntries: 0, packagesChecked: 1234, unreadableDirs: 0 },
  ...over,
}) as unknown as ExposureReport
const mcp = (servers: McpAuditReport['servers'] = [], high = 0, medium = 0): McpAuditReport => ({
  scannedAt: '', configsFound: [], servers, note: '', summary: { servers: servers.length, high, medium, info: 0 },
})

describe('start summary', () => {
  it('says CLEAN with the number of versions checked', () => {
    const [m, s] = summaryLines(exposure(), mcp(), plain)
    assert.match(m, /CLEAN {2}1,234 package versions checked/)
    assert.match(s, /none configured/)
  })

  it('never calls an empty scan clean', () => {
    const [m] = summaryLines(exposure({ stats: { lockfiles: 0, globalPackages: 0, cacheEntries: 0, packagesChecked: 0 } as ExposureReport['stats'] }), mcp(), plain)
    assert.doesNotMatch(m, /CLEAN/)
  })

  it('points to the details when something is found', () => {
    const [m] = summaryLines(exposure({ exposed: true, findings: [{} as ExposureReport['findings'][number]] }), mcp(), plain)
    assert.match(m, /FOUND {2}1 known-malicious version on this machine\. Details: depguard-cli exposure/)
    const server = { name: 'a', client: 'Cursor', configPath: '', scope: 'user', transport: 'stdio', findings: [] } as McpAuditReport['servers'][number]
    assert.match(summaryLines(exposure(), mcp([server], 0, 1), plain)[1], /TO FIX {2}1 finding in 1 servers\. Details: depguard-cli mcp/)
  })
})

describe('detectState', () => {
  it('sees Claude Code, the hook and the depguard MCP server', () => {
    const home = mkdtempSync(join(tmpdir(), 'depguard-start-'))
    try {
      assert.deepEqual(detectState(mcp(), home), { claudeCode: false, hookInstalled: false, mcpConfigured: false })
      mkdirSync(join(home, '.claude'))
      writeFileSync(join(home, '.claude', 'settings.json'), JSON.stringify({ hooks: { PreToolUse: [{ matcher: 'Bash', hooks: [{ type: 'command', command: hookCommand('1.0.0') }] }] } }))
      const server = { name: 'depguard', client: 'Claude Code', configPath: '', scope: 'user', transport: 'stdio', package: { name: 'depguard-cli', requested: '1.0.0', pinned: true, resolved: '1.0.0' }, findings: [] } as McpAuditReport['servers'][number]
      assert.deepEqual(detectState(mcp([server]), home), { claudeCode: true, hookInstalled: true, mcpConfigured: true })
    } finally {
      rmSync(home, { recursive: true, force: true })
    }
  })
})
