/**
 * `depguard-cli` with no command: the one thing a newcomer needs to run.
 *
 * 1. Checks this machine: known malware in projects, global installs and the npm cache
 *    (exposure), and the MCP servers the AI tools start (mcp audit). A few lines each.
 * 2. Offers protection, asking before every change: the Claude Code install hook, and
 *    depguard's tools for the AI agent (MCP). Nothing is changed without a yes, and
 *    without a terminal (CI, pipes) nothing is asked: the commands are printed instead.
 */

import { existsSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { spawnSync } from 'node:child_process'
import { createInterface } from 'node:readline/promises'
import { scanExposure } from './exposure.js'
import type { ExposureReport } from './exposure.js'
import { auditMcpServers } from './mcp-audit.js'
import type { McpAuditReport } from './mcp-audit.js'
import { installHook, isHookInstalled, settingsPath } from './hook.js'
import { DEPGUARD_VERSION } from './version.js'

export interface StartState {
  claudeCode: boolean
  hookInstalled: boolean
  mcpConfigured: boolean
}

const n = (x: number) => x.toLocaleString('en-US')

export function detectState(mcp: McpAuditReport, home = homedir()): StartState {
  const hookInstalled = isHookInstalled(home)
  const claudeCode = existsSync(join(home, '.claude')) || existsSync(join(home, '.claude.json'))
  const mcpConfigured = mcp.servers.some(s => s.package?.name === 'depguard-cli' && s.client.startsWith('Claude Code'))
  return { claudeCode, hookInstalled, mcpConfigured }
}

/** The short summary printed for both checks. */
export function summaryLines(exposure: ExposureReport, mcp: McpAuditReport, paint: (code: string, t: string) => string): string[] {
  const lines: string[] = []
  if (exposure.exposed) {
    lines.push(`  Malware      ${paint('1;31', 'FOUND')}  ${exposure.findings.length} known-malicious version${exposure.findings.length === 1 ? '' : 's'} on this machine. Details: depguard-cli exposure`)
  } else if (exposure.incomplete) {
    lines.push(`  Malware      ${paint('1;33', 'INCOMPLETE')}  ${exposure.incomplete.join('. ')}. Details: depguard-cli exposure`)
  } else if (exposure.stats.packagesChecked === 0) {
    lines.push('  Malware      nothing to check: no lock files, installed packages or download caches found')
  } else {
    lines.push(`  Malware      ${paint('1;32', 'CLEAN')}  ${n(exposure.stats.packagesChecked)} package versions checked, none known to be malicious`)
  }
  const { servers, high, medium } = mcp.summary
  if (mcp.incomplete && high + medium === 0) lines.push(`  MCP servers  ${paint('1;33', 'INCOMPLETE')}  ${mcp.incomplete.join('. ')}. Details: depguard-cli mcp`)
  else if (servers === 0) lines.push('  MCP servers  none configured')
  else if (high + medium === 0) lines.push(`  MCP servers  ${paint('1;32', 'CLEAN')}  ${servers} checked, nothing to fix`)
  else lines.push(`  MCP servers  ${paint(high ? '1;31' : '1;33', 'TO FIX')}  ${high + medium} finding${high + medium === 1 ? '' : 's'} in ${servers} servers. Details: depguard-cli mcp`)
  return lines
}

async function ask(rl: ReturnType<typeof createInterface>, question: string): Promise<boolean> {
  const answer = (await rl.question(`  ${question} [Y/n] `)).trim().toLowerCase()
  return answer === '' || answer === 'y' || answer === 'yes' || answer === 's' || answer === 'sim'
}

function claudeOnPath(): boolean {
  return spawnSync('claude', ['--version'], { stdio: 'ignore' }).status === 0
}

export const MCP_ADD = `claude mcp add --scope user depguard -- npx -y depguard-cli@${DEPGUARD_VERSION} --mcp`

/** Returns the exit code: 2 when malware was found, 3 when something could not be checked, 0 otherwise. */
export async function runStart(): Promise<number> {
  const tty = process.stdout.isTTY && process.stdin.isTTY
  const color = process.stdout.isTTY && !process.env.NO_COLOR
  const paint = (code: string, t: string) => (color ? `\x1b[${code}m${t}\x1b[0m` : t)

  console.log('')
  console.log(`  depguard ${DEPGUARD_VERSION}: checking this machine (about 15 seconds)...`)
  console.log('')
  const exposure = scanExposure({})
  const mcp = await auditMcpServers({})
  for (const l of summaryLines(exposure, mcp, paint)) console.log(l)
  console.log('')

  const state = detectState(mcp)
  const offers: Array<{ question: string; manual: string; apply: () => string }> = []
  if (state.claudeCode && !state.hookInstalled) {
    offers.push({
      question: 'Check every package Claude Code installs, before it installs it? (no context cost)',
      manual: 'npx depguard-cli@latest hook install',
      apply: () => {
        const r = installHook(settingsPath('user'), DEPGUARD_VERSION)
        return `Done. Saved in ${r.path.replace(homedir(), '~')}. Undo: npx depguard-cli@latest hook uninstall`
      },
    })
  }
  if (state.claudeCode && !state.mcpConfigured) {
    offers.push({
      question: 'Give Claude Code depguard\'s security tools (MCP, about 1,100 tokens per session)?',
      manual: MCP_ADD,
      apply: () => {
        if (!claudeOnPath()) return `The claude command was not found. Run it yourself: ${MCP_ADD}`
        const r = spawnSync('claude', MCP_ADD.split(' ').slice(1), { stdio: 'ignore' })
        return r.status === 0 ? 'Done. Undo: claude mcp remove depguard -s user' : `That did not work. Run it yourself: ${MCP_ADD}`
      },
    })
  }

  if (offers.length === 0) {
    console.log(state.claudeCode ? '  Claude Code is already protected by depguard.' : '  Other AI tools: see https://depguard.dev/docs to add depguard to Cursor, VS Code or Windsurf.')
  } else if (!tty) {
    console.log('  Protect your AI agent:')
    for (const o of offers) console.log(`    ${o.manual}`)
  } else {
    console.log('  Protect your AI agent (nothing changes without a yes):')
    const rl = createInterface({ input: process.stdin, output: process.stdout })
    let applied = false
    try {
      for (const o of offers) {
        if (await ask(rl, o.question)) { console.log(`    ${o.apply()}`); applied = true }
        else console.log(`    Skipped. Later: ${o.manual}`)
      }
    } finally {
      rl.close()
    }
    if (applied) console.log('  Restart Claude Code to load the changes.')
  }
  console.log('')
  console.log('  Run it again when a new attack makes the news. All commands: depguard-cli --help')
  console.log('')
  return exposure.exposed ? 2 : exposure.incomplete || mcp.incomplete ? 3 : 0
}
