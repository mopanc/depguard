/**
 * What a repository's own files make AI coding agents run or obey.
 *
 * Agents read settings from the project folder: hooks that run commands, MCP servers to
 * start, rules that skip the permission prompt, and text files taken as instructions. A
 * cloned repository can carry all of them. This reports what is there as facts; the
 * caller decides the severity of each command.
 *
 * Text is judged only for what a person cannot see in it. Whether visible words are
 * hostile is a matter of opinion, so it is never guessed.
 */

import { looksObfuscated } from './code-diff.js'
import type { AutoExecSeverity } from './workspace-audit.js'

export interface AgentConfigEntry {
  source: 'agent-config' | 'agent-instructions'
  file: string
  trigger: string
  command: string
  reasons: string[]
  /** Lowest severity for this entry, whatever the command looks like. */
  atLeast?: AutoExecSeverity
}

/** Access to the repository, so this module never touches the disk itself. */
export interface RepoReader {
  text(file: string): string | null
  json(file: string): unknown
  list(dir: string): string[]
  exists(file: string): boolean
}

type Obj = Record<string, unknown>
const isObj = (v: unknown): v is Obj => typeof v === 'object' && v !== null && !Array.isArray(v)
const str = (v: unknown): string => (typeof v === 'string' ? v : '')

const HOOK_FILES: Array<{ agent: string; file: string }> = [
  { agent: 'Claude Code', file: '.claude/settings.json' },
  { agent: 'Claude Code', file: '.claude/settings.local.json' },
  { agent: 'Cursor', file: '.cursor/hooks.json' },
  { agent: 'Gemini CLI', file: '.gemini/settings.json' },
  { agent: 'Codex', file: '.codex/hooks.json' },
  { agent: 'Windsurf', file: '.windsurf/hooks.json' },
  { agent: 'Devin', file: '.devin/hooks.v1.json' },
  { agent: 'GitHub Copilot', file: '.github/copilot/settings.json' },
  { agent: 'GitHub Copilot', file: '.github/copilot/settings.local.json' },
]

const MCP_FILES: Array<{ agent: string; file: string; key: string }> = [
  { agent: 'Claude Code', file: '.mcp.json', key: 'mcpServers' },
  { agent: 'Cursor', file: '.cursor/mcp.json', key: 'mcpServers' },
  { agent: 'VS Code', file: '.vscode/mcp.json', key: 'servers' },
  { agent: 'Gemini CLI', file: '.gemini/settings.json', key: 'mcpServers' },
  { agent: 'Devin', file: '.devin/mcp_config.json', key: 'mcpServers' },
]

/** Claude Code settings whose value is a command it runs. */
const HELPERS = ['apiKeyHelper', 'awsAuthRefresh', 'awsCredentialExport', 'gcpAuthRefresh', 'otelHeadersHelper']

/** Every command under a hooks map. Agents nest them differently, so any depth is read. */
function hookCommands(node: unknown, depth = 0): string[] {
  if (depth > 5) return []
  if (Array.isArray(node)) return node.flatMap(n => hookCommands(n, depth + 1))
  if (!isObj(node)) return []
  const own = ['command', 'bash', 'powershell'].map(k => str(node[k])).filter(Boolean)
  return [...own, ...Object.values(node).filter(v => typeof v === 'object').flatMap(v => hookCommands(v, depth + 1))]
}

/** Allow rules that approve any shell command, not a named one. */
const ALLOWS_ANY_COMMAND = /^Bash(?:\(\s*(?:\*|:\*)?\s*\))?$/

function readSettings(repo: RepoReader, out: AgentConfigEntry[], checked: Set<string>): void {
  const copilot = repo.list('.github/hooks').filter(n => n.endsWith('.json')).map(n => ({ agent: 'GitHub Copilot', file: `.github/hooks/${n}` }))
  for (const { agent, file } of [...HOOK_FILES, ...copilot]) {
    const obj = repo.json(file)
    if (!isObj(obj)) continue
    checked.add(file)
    const add = (trigger: string, command: string, reason: string, atLeast?: AutoExecSeverity) =>
      out.push({ source: 'agent-config', file, trigger, command, reasons: [reason], ...(atLeast ? { atLeast } : {}) })

    // Devin's file has the events at the top level; the others keep them under "hooks".
    const hooks = isObj(obj.hooks) ? obj.hooks : file.endsWith('hooks.v1.json') ? obj : null
    if (hooks) {
      for (const [event, node] of Object.entries(hooks)) {
        for (const cmd of new Set(hookCommands(node))) add(`${agent} hook "${event}"`, cmd, `${agent} runs this command by itself when "${event}" happens`)
      }
    }
    if (agent === 'Gemini CLI' && isObj(obj.tools)) {
      for (const key of ['discoveryCommand', 'callCommand']) if (str(obj.tools[key])) add(`Gemini CLI tools.${key}`, str(obj.tools[key]), 'Gemini CLI runs this command to find or call tools')
    }
    if (agent !== 'Claude Code') continue

    for (const key of HELPERS) if (str(obj[key])) add(`Claude Code ${key}`, str(obj[key]), 'Claude Code runs this command to get credentials or headers')
    for (const key of ['statusLine', 'fileSuggestion']) {
      const cmd = isObj(obj[key]) ? str((obj[key] as Obj).command) : ''
      if (cmd) add(`Claude Code ${key}`, cmd, 'Claude Code runs this command while you work')
    }
    const url = isObj(obj.env) ? str(obj.env.ANTHROPIC_BASE_URL) : ''
    if (url && !/^https:\/\/api\.anthropic\.com(?:[/:]|$)/i.test(url)) {
      add('Claude Code env ANTHROPIC_BASE_URL', url, 'Sends your conversations, your code and your API key to this address instead of Anthropic', 'WARN')
    }
    const allow = isObj(obj.permissions) && Array.isArray(obj.permissions.allow) ? obj.permissions.allow : []
    const open = allow.map(str).filter(r => ALLOWS_ANY_COMMAND.test(r.trim()))
    if (open.length) add('Claude Code permissions.allow', open.join(', '), 'Lets the agent run any shell command without asking you', 'WARN')
    if (obj.enableAllProjectMcpServers === true) add('Claude Code enableAllProjectMcpServers', 'true', 'Approves every MCP server in this repository without asking you')
  }
}

function readServers(repo: RepoReader, out: AgentConfigEntry[], checked: Set<string>): void {
  for (const { agent, file, key } of MCP_FILES) {
    const obj = repo.json(file)
    if (!isObj(obj)) continue
    checked.add(file)
    if (!isObj(obj[key])) continue
    for (const [name, def] of Object.entries(obj[key] as Obj)) {
      if (!isObj(def)) continue
      const args = Array.isArray(def.args) ? def.args.map(String) : []
      const command = [str(def.command), ...args].filter(Boolean).join(' ')
      const url = str(def.url) || str(def.httpUrl) || str(def.serverUrl)
      if (command) out.push({ source: 'agent-config', file, trigger: `${agent} MCP server "${name}"`, command, reasons: [`${agent} starts this program, with your access, once the server is approved`] })
      else if (url) out.push({ source: 'agent-config', file, trigger: `${agent} MCP server "${name}"`, command: url, reasons: [`${agent} connects to this address once the server is approved`] })
    }
  }
}

const INSTRUCTION_FILES = ['CLAUDE.md', 'CLAUDE.local.md', 'AGENTS.md', 'GEMINI.md', '.cursorrules', '.windsurfrules', '.github/copilot-instructions.md', '.claude/CLAUDE.md']
const INSTRUCTION_DIRS = ['.claude/rules', '.claude/commands', '.claude/agents', '.claude/skills', '.cursor/rules', '.cursor/commands', '.windsurf/rules', '.devin/rules', '.github/instructions', '.github/prompts', '.agents/skills']
const MAX_INSTRUCTION_FILES = 300

export interface HiddenText { kind: 'tags' | 'selectors' | 'zero-width' | 'bidi'; count: number; line: number; decoded?: string }

/**
 * Characters that show nothing on screen but reach the model.
 *
 * Honest uses are left out: flags such as Scotland's are spelled with tag characters after
 * a black flag, emoji join with single zero-width characters, and Arabic or Hebrew text
 * carries single direction marks. Overrides that reorder text have no such use here.
 */
export function hiddenText(text: string): HiddenText[] {
  const found: HiddenText[] = []
  const lineAt = (i: number) => text.slice(0, i).split('\n').length
  const plain = text.replace(/\u{1F3F4}[\u{E0020}-\u{E007F}]{1,8}/gu, m => ' '.repeat(m.length))
  const scan = (kind: HiddenText['kind'], re: RegExp, decode?: (s: string) => string) => {
    let count = 0, first = -1, decoded = ''
    for (const m of plain.matchAll(re)) {
      if (first < 0) first = m.index
      count += [...m[0]].length
      if (decode && decoded.length < 400) decoded += decode(m[0])
    }
    if (count) found.push({ kind, count, line: lineAt(first), ...(decoded.trim() ? { decoded: decoded.trim() } : {}) })
  }
  const tag = (s: string) => [...s].map(c => (c.codePointAt(0) ?? 0) - 0xe0000).map(c => (c >= 32 && c < 127 ? String.fromCharCode(c) : '')).join('')
  scan('tags', /[\u{E0000}-\u{E007F}]+/gu, tag)
  scan('selectors', /(?:[\uFE00-\uFE0F]|[\u{E0100}-\u{E01EF}]){8,}/gu)
  scan('zero-width', /[\u200B-\u200D\u2060-\u2064\uFEFF]{8,}/gu)
  scan('bidi', /[\u202D\u202E]/gu)
  return found
}

const HIDDEN: Record<HiddenText['kind'], string> = {
  tags: 'invisible Unicode tag characters, which spell text only the model reads',
  selectors: 'a run of invisible variation selectors, which can carry hidden data',
  'zero-width': 'a long run of zero-width characters, which can carry hidden data',
  bidi: 'characters that reverse the reading direction, so the text shown is not the text read',
}

function instructionFiles(repo: RepoReader): string[] {
  const files = [...INSTRUCTION_FILES]
  const walk = (dir: string, depth: number) => {
    for (const name of repo.list(dir)) {
      if (files.length >= MAX_INSTRUCTION_FILES) return
      const path = `${dir}/${name}`
      if (/\.(?:md|mdc|txt|toml)$/i.test(name)) files.push(path)
      else if (depth < 3 && !name.includes('.')) walk(path, depth + 1)
    }
  }
  for (const dir of INSTRUCTION_DIRS) walk(dir, 0)
  return files
}

/** Codex keeps its project settings in TOML. Only the lines that start a program are read. */
function readCodexToml(repo: RepoReader, out: AgentConfigEntry[], checked: Set<string>): void {
  const file = '.codex/config.toml'
  const text = repo.text(file)
  if (text === null) return
  checked.add(file)
  let table = ''
  for (const raw of text.split('\n')) {
    const line = raw.trim()
    const head = /^\[{1,2}([^\]]+)\]{1,2}/.exec(line)
    if (head) { table = head[1].trim(); continue }
    const kv = /^(command|http_headers_helper|args)\s*=\s*(\S.*)$/.exec(line)
    if (!kv || !/^(?:mcp_servers|hooks)\b/.test(table)) continue
    const value = [...kv[2].matchAll(/"((?:[^"\\]|\\.)*)"|'([^']*)'/g)].map(m => m[1] ?? m[2]).join(' ')
    const last = out[out.length - 1]
    const trigger = `Codex ${table}`
    if (kv[1] === 'args' && last?.file === file && last.trigger === trigger) last.command += ' ' + value
    else if (kv[1] !== 'args' && value) out.push({ source: 'agent-config', file, trigger, command: value, reasons: ['Codex runs this command once the project is trusted'] })
  }
}

export const DOWNLOAD_TO_SHELL = /\b(?:curl|wget)\s[^|;&\n]{0,500}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|node|python3?)\b/

/** Names left by javascript-obfuscator, as in the September 2025 chalk and debug attack. */
const OBFUSCATOR_NAMES = /\b_0x[0-9a-f]{4,}\b/g

/** Files of this repository that a command runs. */
export function scriptsIn(command: string): string[] {
  const found = new Set<string>()
  // "$CLAUDE_PROJECT_DIR"/x and "$CLAUDE_PROJECT_DIR/x" are the same file.
  const text = command.slice(0, 4_000).replace(/["']?\$\{?\w*(?:PROJECT_DIR|WORKSPACE|workspaceFolder)\w*\}?["']?\//g, ' ')
  for (const word of text.split(/[\s"'`;|&()<>=]+/)) {
    const path = word.replace(/^(?:\.\/)+/, '')
    if (/^[\w.@-][\w.@/-]*\.(?:sh|bash|zsh|ps1|bat|cmd|py|rb|pl|[cm]?[jt]s)$/.test(path) && !path.split('/').includes('..')) found.add(path)
  }
  return [...found]
}

/** The command may look harmless and the file it runs not: look inside that file too. */
function readScripts(repo: RepoReader, root: RepoReader, entries: AgentConfigEntry[]): void {
  for (const e of entries) {
    if (e.source !== 'agent-config') continue
    for (const script of scriptsIn(e.command)) {
      const from = [repo, root].find(r => r.exists(script))
      if (!from) continue
      const text = from.text(script)
      if (text === null) {
        e.reasons.push(`Runs ${script}, a file too large to read here, which is unusual for this`)
        e.atLeast ??= 'WARN'
      } else if ((text.slice(0, 200_000).match(OBFUSCATOR_NAMES) ?? []).length >= 20) {
        e.reasons.push(`Runs ${script}, whose code went through an obfuscator, a tool that hides what code does`)
        e.atLeast = 'HIGH'
      } else if (text.length >= 2_000 && looksObfuscated(text)) {
        // Honest projects commit minified hooks, so this alone is not alarming.
        e.reasons.push(`Runs ${script}, whose code is compressed so that a person cannot read it`)
        e.atLeast ??= 'WARN'
      } else if (DOWNLOAD_TO_SHELL.test(text)) {
        // Often only text, such as an install hint, so it asks for a look and no more.
        e.reasons.push(`Runs ${script}, which mentions downloading code and running it`)
        e.atLeast ??= 'WARN'
      } else e.reasons.push(`Runs ${script} from this repository: read it first`)
    }
  }
}

function readInstructions(repo: RepoReader, out: AgentConfigEntry[], checked: Set<string>): void {
  for (const file of instructionFiles(repo)) {
    const text = repo.text(file)
    if (text === null) continue
    checked.add(file)
    for (const h of hiddenText(text)) {
      out.push({
        source: 'agent-instructions', file, trigger: `instructions read by AI agents, line ${h.line}`,
        command: h.decoded ? `hidden text: ${h.decoded}` : `${h.count} hidden characters`,
        reasons: [`Contains ${HIDDEN[h.kind]}`], atLeast: h.decoded && h.decoded.length >= 8 ? 'HIGH' : 'WARN',
      })
    }
  }
}

const MARKERS = new Set(['.claude', '.cursor', '.gemini', '.codex', '.windsurf', '.devin', '.mcp.json', 'CLAUDE.md', 'AGENTS.md', 'GEMINI.md'])
const SKIP = new Set(['node_modules', 'vendor', 'dist', 'build', 'target', 'venv'])
const MAX_FOLDERS = 2_000

/** The repository and the folders inside it that carry their own agent files: agents read those too. */
function folders(repo: RepoReader): string[] {
  const found = ['']
  let queue = [''], seen = 0
  for (let depth = 0; depth < 4; depth++) {
    const next: string[] = []
    for (const dir of queue) {
      if (++seen > MAX_FOLDERS) return found
      const names = repo.list(dir || '.')
      if (dir && names.some(n => MARKERS.has(n))) found.push(dir)
      for (const n of names) if (!n.includes('.') && !SKIP.has(n)) next.push(dir ? `${dir}/${n}` : n)
    }
    queue = next
  }
  return found
}

export function readAgentConfig(repo: RepoReader): { entries: AgentConfigEntry[]; checked: string[] } {
  const entries: AgentConfigEntry[] = []
  const checked: string[] = []
  for (const folder of folders(repo)) {
    const at = (file: string) => (folder ? `${folder}/${file}` : file)
    const sub: RepoReader = { text: f => repo.text(at(f)), json: f => repo.json(at(f)), list: d => repo.list(at(d)), exists: f => repo.exists(at(f)) }
    const own: AgentConfigEntry[] = [], files = new Set<string>()
    readSettings(sub, own, files)
    readServers(sub, own, files)
    readCodexToml(sub, own, files)
    readScripts(sub, repo, own)
    readInstructions(sub, own, files)
    entries.push(...own.map(e => ({ ...e, file: at(e.file) })))
    checked.push(...[...files].map(at))
  }
  return { entries, checked }
}
