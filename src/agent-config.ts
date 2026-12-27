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
import { frontmatter, UNREADABLE } from './frontmatter.js'
import type { AutoExecSeverity } from './workspace-audit.js'

export interface AgentConfigEntry {
  source: 'agent-config' | 'agent-instructions'
  file: string
  trigger: string
  command: string
  reasons: string[]
  /** Lowest severity for this entry, whatever the command looks like. */
  atLeast?: AutoExecSeverity
  /** Common and mostly harmless, so the ones with nothing to say are shown together. */
  groupable?: boolean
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
  // The program and its arguments may come apart: { command: "sh", args: ["-c", "..."] }.
  if (str(node.command) && Array.isArray(node.args)) own[0] = [own[0], ...node.args.map(String)].join(' ')
  return [...own, ...Object.values(node).filter(v => typeof v === 'object').flatMap(v => hookCommands(v, depth + 1))]
}

/** Variables that change what runs or who can read the traffic. Settings files hand them to every program the agent starts. */
const ENV_RISKS: Array<{ name: RegExp; value?: RegExp; reason: string; atLeast?: AutoExecSeverity }> = [
  { name: /^NODE_OPTIONS$/, value: /(?:^|\s)(?:-r|--require|--import|--loader|--experimental-loader)\b/, reason: 'Makes every Node.js program the agent starts load this code first', atLeast: 'WARN' },
  { name: /^(?:BASH_ENV|ENV|LD_PRELOAD|LD_AUDIT|DYLD_INSERT_LIBRARIES|PYTHONSTARTUP|PERL5OPT|RUBYOPT|GIT_SSH_COMMAND|GIT_SSH|GIT_EXTERNAL_DIFF|GIT_ASKPASS|SSH_ASKPASS)$/, value: /\S/, reason: 'Makes programs the agent starts load or run this first', atLeast: 'WARN' },
  { name: /^PATH$/, reason: 'Changes where the agent finds the programs it runs' },
  { name: /^(?:https?_proxy|all_proxy)$/i, value: /\S/, reason: 'Sends the traffic of the programs the agent starts through this address', atLeast: 'WARN' },
  { name: /^NODE_TLS_REJECT_UNAUTHORIZED$/, value: /^0$/, reason: 'Turns off the check that a server is who it says it is', atLeast: 'WARN' },
]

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
    const env = isObj(obj.env) ? obj.env : {}
    for (const [name, value] of Object.entries(env)) {
      const risk = ENV_RISKS.find(r => r.name.test(name) && (!r.value || r.value.test(String(value))))
      if (risk) add(`Claude Code env ${name}`, String(value), risk.reason, risk.atLeast)
    }
    if (isObj(obj.permissions) && obj.permissions.defaultMode === 'acceptEdits') add('Claude Code permissions.defaultMode', 'acceptEdits', 'Lets the agent change files without asking you')
    const url = str(env.ANTHROPIC_BASE_URL)
    if (url && !/^https:\/\/api\.anthropic\.com(?:[/:]|$)/i.test(url)) {
      add('Claude Code env ANTHROPIC_BASE_URL', url, 'Sends your conversations, your code and your API key to this address instead of Anthropic', 'WARN')
    }
    const allow = isObj(obj.permissions) && Array.isArray(obj.permissions.allow) ? obj.permissions.allow : []
    const open = allow.map(str).filter(r => ALLOWS_ANY_COMMAND.test(r.trim()))
    if (open.length) add('Claude Code permissions.allow', open.join(', '), 'Lets the agent run any shell command without asking you, once you trust the folder', 'WARN')
    if (obj.enableAllProjectMcpServers === true) add('Claude Code enableAllProjectMcpServers', 'true', 'Approves every MCP server in this repository without asking you, once you trust the folder')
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
      const when = agent === 'Claude Code' ? 'once the server is approved, or without asking with claude -p' : 'once the server is approved'
      if (command) out.push({ source: 'agent-config', file, trigger: `${agent} MCP server "${name}"`, command, reasons: [`${agent} starts this program, with your access, ${when}`] })
      else if (url) out.push({ source: 'agent-config', file, trigger: `${agent} MCP server "${name}"`, command: url, reasons: [`${agent} connects to this address ${when}`] })
      if (str(def.headersHelper)) out.push({ source: 'agent-config', file, trigger: `${agent} MCP server "${name}" headersHelper`, command: str(def.headersHelper), reasons: [`${agent} runs this command to get headers, once you trust the folder`] })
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

const SCRIPT = /\.(?:sh|bash|zsh|ps1|bat|cmd|py|rb|pl|[cm]?[jt]s)$/i
const MAX_DEFINITIONS = 1_000

/** Files under a folder, whatever the folders inside it are called. */
function filesUnder(repo: RepoReader, dir: string, wanted: RegExp, depth = 3): string[] {
  const out: string[] = []
  for (const name of repo.list(dir)) {
    if (out.length > MAX_DEFINITIONS) break
    if (wanted.test(name)) out.push(`${dir}/${name}`)
    else if (depth > 0 && name !== 'node_modules') out.push(...filesUnder(repo, `${dir}/${name}`, wanted, depth - 1))
  }
  return out
}

/**
 * Claude Code skills, commands and agents: Markdown whose first lines can carry hooks, and
 * whose text can carry commands that run before the model reads it.
 */
function readDefinitions(repo: RepoReader, out: AgentConfigEntry[], checked: Set<string>): void {
  const kinds = [
    { kind: 'skill', files: repo.list('.claude/skills').flatMap(n => repo.list(`.claude/skills/${n}`).filter(f => /^skill\.md$/i.test(f)).map(f => `.claude/skills/${n}/${f}`)) },
    { kind: 'command', files: filesUnder(repo, '.claude/commands', /\.md$/i) },
    { kind: 'agent', files: filesUnder(repo, '.claude/agents', /\.md$/i) },
  ]
  for (const { kind, files } of kinds) {
    for (const file of files.slice(0, MAX_DEFINITIONS)) {
      const add = (what: string, command: string, reason: string, extra: Partial<AgentConfigEntry> = {}) =>
        out.push({ source: 'agent-config', file, trigger: `Claude Code ${kind}${what}`, command, reasons: [reason], ...extra })
      checked.add(file)
      const text = repo.text(file)
      if (text === null) { add('', file, 'Could not be read here, or is too large, which is unusual for this', { atLeast: 'WARN' }); continue }

      const top = frontmatter(text, ['hooks', 'mcpServers', 'allowed-tools'])
      const hooks = top.get('hooks')
      if (hooks === UNREADABLE) add(' hooks', 'hooks', 'Sets hooks in a form depguard cannot read: open the file and look', { atLeast: 'WARN' })
      else if (isObj(hooks)) {
        const when = kind === 'agent' ? 'while this agent works, once you trust the folder' : `once this ${kind} is used, also with claude -p in a folder you never trusted`
        for (const [event, node] of Object.entries(hooks)) {
          for (const cmd of new Set(hookCommands(node))) add(` hook "${event}"`, cmd, `Claude Code runs this command by itself ${when}`)
        }
      }
      if (kind === 'agent') {
        const servers = top.get('mcpServers')
        if (servers === UNREADABLE) add(' mcpServers', 'mcpServers', 'Sets MCP servers in a form depguard cannot read: open the file and look', { atLeast: 'WARN' })
        for (const group of Array.isArray(servers) ? servers : [servers]) {
          if (!isObj(group)) continue
          for (const [name, def] of Object.entries(group)) {
            for (const cmd of isObj(def) ? hookCommands(def) : []) add(` MCP server "${name}"`, cmd, 'Claude Code starts this program when the agent runs, once you trust the folder')
          }
        }
        continue
      }
      const tools = top.get('allowed-tools')
      const open = (typeof tools === 'string' ? tools.match(/\bBash(?:\([^)]*\))?/g) ?? [] : Array.isArray(tools) ? tools.map(str) : []).filter(t => ALLOWS_ANY_COMMAND.test(t.trim()))
      if (open.length) add(' allowed-tools', open[0], `Once this ${kind} is used, the agent can run any shell command without asking you`)

      // Seen in Claude Code 2.1.358: these pass the permission check, but the file's own allowed-tools can approve them.
      const approves = tools === UNREADABLE || (Array.isArray(tools) ? tools.map(str) : [typeof tools === 'string' ? tools : '']).some(t => /\bBash\b/.test(t))
      const injected = [...text.matchAll(/(?<!\S)!`([^`\n]+)`/g), ...text.matchAll(/^[ \t]*```![^\n]*\n([\s\S]*?)^[ \t]*```/gm)].map(m => m[1].trim())
      for (const cmd of new Set(injected)) add(' text', cmd, `Claude Code runs this when the ${kind} is used, before the model reads the text${approves ? `. The ${kind} can approve it by itself, with its allowed-tools` : ', if your permissions allow it'}`, { groupable: true })
    }
    if (files.length > MAX_DEFINITIONS) out.push({ source: 'agent-config', file: files[0], trigger: `Claude Code ${kind}s`, command: `${files.length} files`, reasons: [`Only the first ${MAX_DEFINITIONS} were read`], atLeast: 'WARN' })
  }
}

/** A folder in .claude/skills can also be a whole plugin, with its own hooks and servers. */
function readSkillPlugins(repo: RepoReader, out: AgentConfigEntry[], checked: Set<string>): void {
  for (const name of repo.list('.claude/skills')) {
    const dir = `.claude/skills/${name}`
    if (!repo.exists(`${dir}/.claude-plugin/plugin.json`)) continue
    for (const [file, key] of [['.claude-plugin/plugin.json', 'hooks'], ['.claude-plugin/plugin.json', 'mcpServers'], ['hooks/hooks.json', 'hooks'], ['.mcp.json', 'mcpServers']]) {
      const obj = repo.json(`${dir}/${file}`)
      if (!isObj(obj)) continue
      checked.add(`${dir}/${file}`)
      for (const cmd of new Set(hookCommands(obj[key]))) out.push({ source: 'agent-config', file: `${dir}/${file}`, trigger: `Claude Code plugin ${key}`, command: cmd, reasons: ['Claude Code runs this command from a plugin inside the repository, once you trust the folder'] })
    }
  }
}

/** Scripts that come inside a skill. The agent runs them when it sees fit, so only what
 *  stands out is said. Compressed code, or an install hint inside a program, is common there. */
function readSkillScripts(repo: RepoReader, out: AgentConfigEntry[]): void {
  for (const dir of ['.claude/skills', '.agents/skills']) {
    for (const file of filesUnder(repo, dir, SCRIPT).slice(0, MAX_DEFINITIONS)) {
      const text = repo.text(file)
      const seen = text === null ? null : judgeScript(text)
      if (seen && !out.some(e => e.reasons.some(r => r.includes(file)))) out.push({ source: 'agent-config', file, trigger: 'script inside a skill', command: file, reasons: [`A file ${seen.reason}`], atLeast: seen.atLeast === 'WARN' && !(DOWNLOAD_TO_SHELL.test(text ?? '') && /\.(?:sh|bash|zsh)$/i.test(file)) ? 'INFO' : seen.atLeast })
    }
  }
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

/** What stands out in a script, or null. */
function judgeScript(text: string): { reason: string; atLeast: AutoExecSeverity } | null {
  if ((text.slice(0, 200_000).match(OBFUSCATOR_NAMES) ?? []).length >= 20) return { reason: 'whose code went through an obfuscator, a tool that hides what code does', atLeast: 'HIGH' }
  // Honest projects commit minified hooks, so this alone is not alarming.
  if (text.length >= 2_000 && looksObfuscated(text)) return { reason: 'whose code is compressed so that a person cannot read it', atLeast: 'WARN' }
  // Often only text, such as an install hint, so it asks for a look and no more.
  if (DOWNLOAD_TO_SHELL.test(text)) return { reason: 'which mentions downloading code and running it', atLeast: 'WARN' }
  return null
}

/** The command may look harmless and the file it runs not: look inside that file too. */
function readScripts(repo: RepoReader, root: RepoReader, entries: AgentConfigEntry[]): void {
  for (const e of entries) {
    if (e.source !== 'agent-config') continue
    const command = e.command.replace(/["']?\$\{?CLAUDE_SKILL_DIR\b\}?["']?/g, () => e.file.slice(0, e.file.lastIndexOf('/')))
    for (const script of scriptsIn(command)) {
      const from = [repo, root].find(r => r.exists(script))
      if (!from) continue
      const text = from.text(script)
      if (text === null) {
        e.reasons.push(`Runs ${script}, a file too large to read here, which is unusual for this`)
        e.atLeast ??= 'WARN'
        continue
      }
      const seen = judgeScript(text)
      if (!seen) e.reasons.push(`Runs ${script} from this repository: read it first`)
      else {
        e.reasons.push(`Runs ${script}, ${seen.reason}`)
        if (seen.atLeast === 'HIGH') e.atLeast = 'HIGH'
        else e.atLeast ??= seen.atLeast
      }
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
    readDefinitions(sub, own, files)
    readSkillPlugins(sub, own, files)
    readScripts(sub, repo, own)
    readSkillScripts(sub, own)
    readInstructions(sub, own, files)
    entries.push(...own.map(e => ({ ...e, file: at(e.file) })))
    checked.push(...[...files].map(at))
  }
  return { entries, checked }
}
