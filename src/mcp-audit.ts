/**
 * MCP server audit: what the MCP servers configured on this machine can do to it.
 *
 * AI clients (Claude Code, Claude Desktop, Cursor, VS Code, Windsurf, Gemini CLI) start
 * MCP servers with the user's access: files, tokens, email, source code. Most servers are
 * npm packages started with `npx -y <package>`, which downloads whatever version is newest
 * on every start. A hijacked release reaches every user on their next restart.
 *
 * For each configured server this reports facts with a plain risk and an exact fix:
 * - known-malicious version (advisory database, exact version): the only "malicious" verdict;
 * - package name that does not exist on npm (anyone could publish it);
 * - unpinned version;
 * - unusual recent release (release signals, as in `guard`);
 * - name one or two letters away from a well-known MCP server;
 * - secrets written in plain text in the config;
 * - remote server over plain HTTP.
 *
 * Read-only: it never edits a config. Secret values never appear in the report, only a
 * masked prefix and the length. Zero dependencies.
 */

import { readFileSync, statSync } from 'node:fs'
import { homedir, platform } from 'node:os'
import { basename, join, resolve, sep } from 'node:path'
import { getCompromisedIncidents, isDatabaseLoaded, DATABASE_MISSING } from './advisory-db.js'
import { DOWNLOAD_TO_SHELL } from './agent-config.js'
import { levenshtein } from './guard.js'
import { metadataSignals } from './release-signals.js'
import { parseJsonc } from './workspace-audit.js'
import type { FetchFn, NpmPackageData } from './types.js'

export type McpSeverity = 'high' | 'medium' | 'info'

export interface McpFinding {
  id:
    | 'known-malicious' | 'package-missing' | 'package-unpublished' | 'version-missing' | 'unpinned' | 'release-signals'
    | 'similar-name' | 'not-mcp-server' | 'plaintext-secret' | 'plain-http' | 'local-command' | 'not-npm' | 'downloads-and-runs'
  severity: McpSeverity
  title: string
  /** What could happen, in plain language. */
  risk: string
  /** What to change, as exactly as possible. */
  fix: string
}

export interface McpServerReport {
  name: string
  client: string
  configPath: string
  /** user: applies everywhere; project: a file inside a project folder (may be committed). */
  scope: 'user' | 'project'
  transport: 'stdio' | 'http' | 'sse'
  command?: string
  url?: string
  package?: { name: string; requested: string | null; pinned: boolean; resolved: string | null }
  findings: McpFinding[]
  /** npm did not answer about this package, so its name and version were not checked. */
  unchecked?: true
}

export interface McpAuditReport {
  scannedAt: string
  configsFound: string[]
  servers: McpServerReport[]
  /** Why the answer is not complete, one line each. Present only when something was not checked. */
  incomplete?: string[]
  summary: { servers: number; high: number; medium: number; info: number }
  note: string
}

export interface McpAuditOptions {
  /** Home directory to read user configs from (tests). Default: os.homedir(). */
  home?: string
  /** Project folders whose .mcp.json, .cursor/, .vscode/ and .gemini/ configs are read. Default: current directory. */
  projects?: string[]
  /** Skip the npm registry (existence, pinned version, release signals). */
  offline?: boolean
  fetcher?: FetchFn
  /** Platform for user config locations (tests). */
  os?: NodeJS.Platform
}

// --- config discovery -------------------------------------------------------

interface RawServer {
  name: string
  client: string
  configPath: string
  scope: 'user' | 'project'
  def: Record<string, unknown>
}

/** null when there is no such file. A file that exists but cannot be read goes to `unread`. */
function readJson(path: string, unread: Set<string>): Record<string, unknown> | null {
  try {
    const text = readFileSync(path, 'utf8')
    const parsed = parseJsonc(text)
    if (parsed && typeof parsed === 'object') return parsed as Record<string, unknown>
    if (text.trim()) unread.add(path)
    return null
  } catch (err) {
    // No file, a folder on the way that is not one, or a folder with this name: there is no config here
    if (!['ENOENT', 'ENOTDIR', 'EISDIR'].includes((err as NodeJS.ErrnoException).code ?? '')) unread.add(path)
    return null
  }
}

function serversIn(obj: unknown): Array<[string, Record<string, unknown>]> {
  if (!obj || typeof obj !== 'object') return []
  return Object.entries(obj as Record<string, unknown>)
    .filter(([, v]) => v && typeof v === 'object' && !Array.isArray(v))
    .map(([k, v]) => [k, v as Record<string, unknown>])
}

function userConfigs(home: string, os: NodeJS.Platform): Array<{ client: string; path: string; key: string }> {
  const appData = os === 'win32' ? (process.env.APPDATA ?? join(home, 'AppData', 'Roaming')) : ''
  const support = os === 'darwin' ? join(home, 'Library', 'Application Support') : os === 'win32' ? appData : join(home, '.config')
  return [
    { client: 'Claude Desktop', path: join(support, 'Claude', 'claude_desktop_config.json'), key: 'mcpServers' },
    { client: 'Cursor', path: join(home, '.cursor', 'mcp.json'), key: 'mcpServers' },
    { client: 'Windsurf', path: join(home, '.codeium', 'windsurf', 'mcp_config.json'), key: 'mcpServers' },
    { client: 'VS Code', path: join(support, 'Code', 'User', 'mcp.json'), key: 'servers' },
    { client: 'VS Code', path: join(support, 'Code', 'User', 'settings.json'), key: 'mcp.servers' },
    { client: 'Gemini CLI', path: join(home, '.gemini', 'settings.json'), key: 'mcpServers' },
  ]
}

const PROJECT_CONFIGS = [
  { client: 'Claude Code', file: '.mcp.json', key: 'mcpServers' },
  { client: 'Cursor', file: join('.cursor', 'mcp.json'), key: 'mcpServers' },
  { client: 'VS Code', file: join('.vscode', 'mcp.json'), key: 'servers' },
  { client: 'Gemini CLI', file: join('.gemini', 'settings.json'), key: 'mcpServers' },
]

function pick(obj: Record<string, unknown>, key: string): unknown {
  if (key === 'mcp.servers') return (obj.mcp as Record<string, unknown> | undefined)?.servers ?? obj['mcp.servers']
  return obj[key]
}

export function discoverServers(options: McpAuditOptions = {}): { servers: RawServer[]; configsFound: string[]; unread: string[] } {
  const unread = new Set<string>()
  const home = options.home ?? homedir()
  const os = options.os ?? platform()
  const servers: RawServer[] = []
  const configsFound = new Set<string>()
  const projects = new Set((options.projects ?? [process.cwd()]).map(p => resolve(p)))

  // Claude Code keeps user servers and per-project servers in ~/.claude.json
  const claudeJsonPath = join(home, '.claude.json')
  const claudeJson = readJson(claudeJsonPath, unread)
  if (claudeJson) {
    for (const [name, def] of serversIn(claudeJson.mcpServers)) {
      servers.push({ name, client: 'Claude Code', configPath: claudeJsonPath, scope: 'user', def })
      configsFound.add(claudeJsonPath)
    }
    const projectsMap = claudeJson.projects as Record<string, { mcpServers?: unknown }> | undefined
    for (const [path, p] of Object.entries(projectsMap ?? {})) {
      for (const [name, def] of serversIn(p?.mcpServers)) {
        servers.push({ name, client: `Claude Code (project ${path})`, configPath: claudeJsonPath, scope: 'user', def })
        configsFound.add(claudeJsonPath)
      }
      // Projects Claude Code knows about may hold their own .mcp.json
      if (options.projects === undefined) projects.add(path)
    }
  }

  for (const c of userConfigs(home, os)) {
    const json = readJson(c.path, unread)
    if (!json) continue
    for (const [name, def] of serversIn(pick(json, c.key))) {
      servers.push({ name, client: c.client, configPath: c.path, scope: 'user', def })
      configsFound.add(c.path)
    }
  }

  for (const project of projects) {
    for (const c of PROJECT_CONFIGS) {
      const path = join(project, c.file)
      const json = readJson(path, unread)
      if (!json) continue
      for (const [name, def] of serversIn(pick(json, c.key))) {
        servers.push({ name, client: c.client, configPath: path, scope: 'project', def })
        configsFound.add(path)
      }
    }
  }

  return { servers, configsFound: [...configsFound], unread: [...unread] }
}

// --- package resolution -------------------------------------------------------

const RUNNERS: Record<string, string[]> = {
  npx: [],
  bunx: [],
  pnpm: ['dlx'],
  yarn: ['dlx'],
  bun: ['x'],
}
/** npx/pnpm/yarn flags that take a value. */
const FLAGS_WITH_VALUE = new Set(['-p', '--package', '-c', '--call', '--registry', '--cache', '--userconfig'])

export interface NpmLaunch { spec: string; name: string; requested: string | null; pinned: boolean }

export function parseSpec(spec: string): { name: string; requested: string | null } {
  const at = spec.startsWith('@') ? spec.indexOf('@', 1) : spec.indexOf('@')
  return at > 0 ? { name: spec.slice(0, at), requested: spec.slice(at + 1) || null } : { name: spec, requested: null }
}

const isExactVersion = (v: string | null) => !!v && /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/.test(v)

/** The npm package an MCP server is started from, if it is started through npx, pnpm dlx, yarn dlx or bunx. */
export function npmLaunch(command: string | undefined, args: string[]): NpmLaunch | null {
  if (!command) return null
  let cmd = basename(command).replace(/\.(cmd|exe|ps1)$/i, '').toLowerCase()
  let rest = [...args]
  // Windows wrappers: cmd /c npx ...
  if (cmd === 'cmd' && /^\/c$/i.test(rest[0] ?? '')) {
    cmd = basename(rest[1] ?? '').replace(/\.(cmd|exe)$/i, '').toLowerCase()
    rest = rest.slice(2)
  }
  const sub = RUNNERS[cmd]
  if (!sub) return null
  for (const s of sub) {
    if (rest[0] !== s) return null
    rest = rest.slice(1)
  }
  let spec: string | null = null
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i]
    if (a === '--') { spec = spec ?? rest[i + 1] ?? null; break }
    if (a.startsWith('--package=')) { spec = a.slice('--package='.length); break }
    if (a === '-p' || a === '--package') { spec = rest[i + 1] ?? null; break }
    if (FLAGS_WITH_VALUE.has(a)) { i++; continue }
    if (a.startsWith('-')) continue
    spec = a
    break
  }
  if (!spec || spec.startsWith('.') || spec.startsWith('/') || spec.includes(':')) return null
  const { name, requested } = parseSpec(spec)
  return { spec, name, requested, pinned: isExactVersion(requested) }
}

// --- checks -------------------------------------------------------------------

/** Well-known MCP server packages, for lookalike names. */
const KNOWN_MCP_PACKAGES = [
  '@modelcontextprotocol/server-filesystem', '@modelcontextprotocol/server-memory', '@modelcontextprotocol/server-everything',
  '@modelcontextprotocol/server-sequential-thinking', '@modelcontextprotocol/server-github', '@modelcontextprotocol/server-postgres',
  '@modelcontextprotocol/server-brave-search', '@modelcontextprotocol/server-puppeteer', '@modelcontextprotocol/server-slack',
  '@modelcontextprotocol/server-gdrive', '@modelcontextprotocol/server-google-maps', '@modelcontextprotocol/server-redis',
  '@playwright/mcp', '@upstash/context7-mcp', 'chrome-devtools-mcp', '@notionhq/notion-mcp-server', '@supabase/mcp-server-supabase',
  'figma-developer-mcp', 'firecrawl-mcp', '@browsermcp/mcp', 'mcp-remote', '@sentry/mcp-server', '@stripe/mcp',
  '@cloudflare/mcp-server-cloudflare', '@heroku/mcp-server', 'depguard-cli', '@modelcontextprotocol/inspector',
]

export function similarMcpPackages(name: string): string[] {
  if (KNOWN_MCP_PACKAGES.includes(name) || name.length < 8) return []
  return KNOWN_MCP_PACKAGES.filter(k => Math.abs(k.length - name.length) <= 2 && levenshtein(k, name) <= 2)
}

const SECRET_KEY = /(token|secret|passw(or)?d|passwd|api[_-]?key|access[_-]?key|private[_-]?key|credential|auth|bearer|session)/i
const SECRET_VALUE = [
  /\bgh[pousr]_[A-Za-z0-9]{30,}/, /\bgithub_pat_[A-Za-z0-9_]{40,}/, /\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}/, /\bxox[abposr]-[A-Za-z0-9-]{10,}/,
  /\bAKIA[0-9A-Z]{16}\b/, /\bglpat-[A-Za-z0-9_-]{20,}/, /\bnpm_[A-Za-z0-9]{30,}/, /\bAIza[0-9A-Za-z_-]{35}\b/,
  /\bey[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/, /\bsntrys_[A-Za-z0-9]{20,}/, /\bsbp_[a-f0-9]{30,}/,
]

/** A reference to an environment variable or input, not a literal value. */
const isReference = (v: string) => /^\$\{?[A-Za-z_][A-Za-z0-9_:.]*\}?$/.test(v.trim()) || /\$\{(env|input):/.test(v)
const isPlaceholder = (v: string) => /^(<.*>|your[-_ ].*|x{4,}|\*+|changeme|todo|placeholder|\.\.\.)$/i.test(v.trim())

export function mask(value: string): string {
  const v = value.trim()
  return `${v.slice(0, 4)}… (${v.length} characters)`
}

interface SecretHit { where: string; masked: string }

export function findSecrets(def: Record<string, unknown>): SecretHit[] {
  const hits: SecretHit[] = []
  const looksSecret = (v: string) => SECRET_VALUE.some(r => r.test(v))
  const check = (where: string, key: string | null, value: unknown) => {
    if (typeof value !== 'string' || !value.trim() || isReference(value) || isPlaceholder(value)) return
    const byValue = looksSecret(value)
    const byKey = key !== null && SECRET_KEY.test(key) && value.trim().length >= 12 && !/\s/.test(value.trim())
    if (byValue || byKey) hits.push({ where, masked: mask(byValue ? (SECRET_VALUE.map(r => value.match(r)?.[0]).find(Boolean) ?? value) : value) })
  }
  for (const [k, v] of Object.entries((def.env as Record<string, unknown>) ?? {})) check(`env ${k}`, k, v)
  for (const [k, v] of Object.entries((def.headers as Record<string, unknown>) ?? {})) {
    // "Authorization: Bearer <token>" carries the secret after the scheme
    const raw = typeof v === 'string' ? v.replace(/^(Bearer|Basic|Token)\s+/i, '') : v
    check(`header ${k}`, k, raw)
  }
  const args = Array.isArray(def.args) ? def.args : []
  args.forEach((a, i) => {
    if (typeof a !== 'string') return
    const eq = a.match(/^--?([A-Za-z0-9_-]+)=(.+)$/)
    if (eq) check(`argument ${i + 1} (--${eq[1]})`, eq[1], eq[2])
    else if (looksSecret(a)) check(`argument ${i + 1}`, null, a)
    else {
      const prev = args[i - 1]
      if (typeof prev === 'string' && /^--?[A-Za-z0-9_-]+$/.test(prev) && SECRET_KEY.test(prev)) check(`argument ${i + 1} (${prev})`, prev, a)
    }
  })
  const url = typeof def.url === 'string' ? def.url : typeof def.serverUrl === 'string' ? def.serverUrl : null
  if (url) {
    try {
      const u = new URL(url)
      for (const [k, v] of u.searchParams) check(`URL parameter ${k}`, k, v)
      if (u.password) check('URL password', 'password', u.password)
    } catch { /* not a URL */ }
  }
  return hits
}

function secretFix(client: string, scope: 'user' | 'project', configPath: string, writable: boolean): string {
  const move =
    client.startsWith('Claude Code') ? 'In Claude Code, write "${MY_TOKEN}" in the config and set MY_TOKEN in your shell profile.'
      : client === 'Cursor' ? 'In Cursor, write "${env:MY_TOKEN}" in the config and set MY_TOKEN in your shell profile.'
        : client === 'VS Code' ? 'In VS Code, declare it under "inputs" with "password": true and refer to it as "${input:my-token}", so VS Code keeps it in its secret storage.'
          : 'Keep the value out of shared files: this client reads the config as is, so keep the file private and never commit or paste it.'
  const parts = [move]
  if (scope === 'project') parts.push('This file is inside a project folder: check it is not committed (git log -p -- ' + basename(configPath) + '). If it was, revoke the key now, because deleting the line does not remove it from git history.')
  if (writable) parts.push(`The file can be read by other users on this machine: chmod 600 "${configPath}".`)
  return parts.join(' ')
}

const LOCALHOST = new Set(['localhost', '127.0.0.1', '::1', '[::1]', '0.0.0.0'])

async function fetchPackument(name: string, fetcher: FetchFn): Promise<{ status: 'ok'; pkg: NpmPackageData } | { status: 'missing' } | { status: 'unknown' }> {
  try {
    const encoded = name.startsWith('@') ? '@' + encodeURIComponent(name.slice(1)) : encodeURIComponent(name)
    const res = await fetcher(`https://registry.npmjs.org/${encoded}`, { headers: { Accept: 'application/json' } })
    if (res.status === 404) return { status: 'missing' }
    if (!res.ok) return { status: 'unknown' }
    return { status: 'ok', pkg: (await res.json()) as NpmPackageData }
  } catch {
    return { status: 'unknown' }
  }
}

const RECENT_DAYS = 30
const MCP_REGISTRY = 'https://registry.modelcontextprotocol.io/v0/servers'

/** Does this package manifest say it is (or ships) an MCP server? */
export function looksLikeMcpServer(manifest: { name?: string; description?: string; keywords?: unknown; dependencies?: Record<string, string>; peerDependencies?: Record<string, string>; optionalDependencies?: Record<string, string> }): boolean {
  const keywords = Array.isArray(manifest.keywords) ? manifest.keywords.filter(k => typeof k === 'string') : []
  const text = [manifest.name ?? '', manifest.description ?? '', ...keywords].join(' ').toLowerCase()
  if (/\bmcp\b|mcp[-_]|[-_/]mcp|model[ -]?context[ -]?protocol/.test(text)) return true
  const deps = Object.keys({ ...manifest.dependencies, ...manifest.peerDependencies, ...manifest.optionalDependencies })
  return deps.some(d => /modelcontextprotocol|fastmcp|mcp/i.test(d))
}

/** Is this npm package listed as the package of a server in the official MCP Registry? null when the registry cannot be reached. */
export async function listedInMcpRegistry(name: string, fetcher: FetchFn): Promise<boolean | null> {
  const last = name.split('/').pop() ?? name
  const queries = [...new Set([name.startsWith('@') ? name.slice(1, name.indexOf('/')) : name, last])]
  let reached = false
  for (const q of queries) {
    try {
      const res = await fetcher(`${MCP_REGISTRY}?search=${encodeURIComponent(q)}&limit=100`, { headers: { Accept: 'application/json' } })
      if (!res.ok) continue
      reached = true
      const data = (await res.json()) as { servers?: Array<{ server?: { packages?: Array<{ registryType?: string; identifier?: string }> } }> }
      if (data.servers?.some(s => s.server?.packages?.some(p => p.registryType === 'npm' && p.identifier === name))) return true
    } catch { /* try the next query */ }
  }
  return reached ? false : null
}

async function checkServer(raw: RawServer, options: McpAuditOptions): Promise<McpServerReport> {
  const def = raw.def
  const url = typeof def.url === 'string' ? def.url : typeof def.serverUrl === 'string' ? def.serverUrl : undefined
  const type = typeof def.type === 'string' ? def.type.toLowerCase() : ''
  const transport: McpServerReport['transport'] = url ? (type === 'sse' ? 'sse' : 'http') : 'stdio'
  const command = typeof def.command === 'string' ? def.command : undefined
  const args = Array.isArray(def.args) ? def.args.filter((a): a is string => typeof a === 'string') : []
  const report: McpServerReport = { name: raw.name, client: raw.client, configPath: raw.configPath, scope: raw.scope, transport, command, url, findings: [] }
  const f = report.findings

  // Secrets in plain text
  const secrets = findSecrets(def)
  if (secrets.length) {
    let writable = false
    try { writable = platform() !== 'win32' && (statSync(raw.configPath).mode & 0o044) !== 0 } catch { /* ignore */ }
    f.push({
      id: 'plaintext-secret',
      severity: raw.scope === 'project' ? 'high' : 'medium',
      title: `Secret written in plain text: ${secrets.map(s => `${s.where} = ${s.masked}`).join('; ')}`,
      risk: 'Anyone or anything that can read this file gets the key: a backup, a shared screen, a pasted config, a malicious package that reads your home folder.',
      fix: secretFix(raw.client, raw.scope, raw.configPath, writable),
    })
  }

  // Remote servers
  if (url) {
    try {
      const u = new URL(url)
      if (u.protocol === 'http:' && !LOCALHOST.has(u.hostname)) {
        f.push({
          id: 'plain-http',
          severity: 'high',
          title: `Remote server over plain HTTP: ${u.origin}`,
          risk: 'Everything the agent sends and receives, including any token in the headers, crosses the network unencrypted and can be read or changed on the way.',
          fix: `Use the https:// address of this server. If it has none, remove the "${raw.name}" entry from ${raw.configPath}.`,
        })
      }
    } catch { /* not a URL */ }
    return report
  }

  const launch = npmLaunch(command, args)
  if (!launch) {
    const line = [command, ...args].join(' ')
    if (command && DOWNLOAD_TO_SHELL.test(line)) {
      f.push({
        id: 'downloads-and-runs',
        severity: 'high',
        title: 'Downloads code from the internet and runs it every time it starts',
        risk: 'Whoever controls that address decides what runs on this machine, with your access, and can change it at any time.',
        fix: `Remove the "${raw.name}" entry from ${raw.configPath}, unless you control that address. Then install the server from a pinned version.`,
      })
    } else if (command) {
      const local = command.includes('/') || command.includes('\\') || ['node', 'deno', 'bun'].includes(basename(command).toLowerCase()) || args.some(a => /\.(c|m)?[jt]s$/.test(a))
      f.push(local
        ? { id: 'local-command', severity: 'info', title: `Runs a program from this disk: ${command}${args.length ? ' ' + args.slice(0, 2).join(' ') : ''}`, risk: 'depguard does not check local programs.', fix: 'Nothing to do if you know where it came from.' }
        : { id: 'not-npm', severity: 'info', title: `Started with ${basename(command)}: not an npm package`, risk: 'depguard checks npm packages only (Python, Docker and other runners are not checked).', fix: 'Pin the version in that tool too (uvx package==1.2.3, docker image@sha256:...).' })
    }
    return report
  }

  report.package = { name: launch.name, requested: launch.requested, pinned: launch.pinned, resolved: launch.pinned ? launch.requested : null }

  const similar = similarMcpPackages(launch.name)
  if (similar.length) {
    f.push({
      id: 'similar-name',
      severity: 'medium',
      title: `Name is one or two letters away from ${similar.join(', ')}`,
      risk: 'Lookalike names are a common way to get a malicious server installed instead of the real one.',
      fix: `Check you meant "${launch.name}" and not "${similar[0]}". If not, correct it in ${raw.configPath}.`,
    })
  }

  let resolved = launch.pinned ? launch.requested : null
  if (!options.offline) {
    const r = await fetchPackument(launch.name, options.fetcher ?? globalThis.fetch)
    if (r.status === 'unknown') report.unchecked = true
    if (r.status === 'missing') {
      f.push({
        id: 'package-missing',
        severity: 'high',
        title: `No package called "${launch.name}" exists on npm`,
        risk: 'Anyone can publish a package under this name, and the next time the client starts this server it would run their code.',
        fix: `Correct the package name, or remove the "${raw.name}" entry from ${raw.configPath}.`,
      })
    } else if (r.status === 'ok' && !Object.keys(r.pkg.versions ?? {}).length) {
      // npm still answers for a package that was removed: dates, and no versions
      f.push({
        id: 'package-unpublished',
        severity: 'high',
        title: `"${launch.name}" was removed from npm: no version is left`,
        risk: 'Packages are removed for many reasons, and malware is one of them. A copy that already ran on this computer is not removed with it.',
        fix: `Find out why it was removed, then remove the "${raw.name}" entry from ${raw.configPath}.`,
      })
    } else if (r.status === 'ok') {
      const pkg = r.pkg
      if (!launch.pinned) resolved = pkg['dist-tags']?.[launch.requested ?? 'latest'] ?? null
      report.package.resolved = resolved
      if (launch.pinned && resolved && !pkg.versions?.[resolved]) {
        f.push({
          id: 'version-missing',
          severity: 'medium',
          title: `Pinned version ${resolved} is no longer on npm`,
          risk: 'npm removes versions that turn out to be malicious, among other reasons. The client cannot start this server as configured.',
          fix: `Check why ${launch.name}@${resolved} was removed before pinning another version.`,
        })
      }
      if (!resolved) {
        // A range such as ^1.2.0, or a tag npm does not have: which version runs is not known here
        report.unchecked = true
        f.push({
          id: 'unpinned',
          severity: 'medium',
          title: `Version not pinned: "${launch.spec}" can change by itself, so the version it runs was not checked`,
          risk: 'The client can download a newer release at any start. If the package or its maintainer is hijacked, that release runs with everything this server can reach.',
          fix: `In ${raw.configPath}, change "${launch.spec}" to one exact version in the "${raw.name}" entry. The newest is ${pkg['dist-tags']?.latest ?? 'not known'}.`,
        })
      }
      if (!launch.pinned && resolved) {
        f.push({
          id: 'unpinned',
          severity: 'medium',
          title: `Version not pinned: "${launch.spec}" runs whatever is newest (today ${resolved})`,
          risk: 'Every time the client starts, it downloads the newest release. If the package or its maintainer is hijacked, your next restart runs the attacker\'s code with everything this server can reach.',
          fix: `In ${raw.configPath}, change "${launch.spec}" to "${launch.name}@${resolved}" in the "${raw.name}" entry. Update it on purpose when you want a newer version.`,
        })
      }
      const manifest = resolved ? (pkg.versions?.[resolved] as Parameters<typeof looksLikeMcpServer>[0] | undefined) : undefined
      if (manifest && !looksLikeMcpServer({ ...manifest, description: manifest.description ?? pkg.description })) {
        const listed = await listedInMcpRegistry(launch.name, options.fetcher ?? globalThis.fetch)
        if (listed === false) {
          f.push({
            id: 'not-mcp-server',
            severity: 'medium',
            title: `"${launch.name}" does not look like an MCP server: ${pkg.description ? `"${pkg.description.slice(0, 90)}"` : 'no description'}, no MCP library, not in the MCP Registry`,
            risk: 'This is often a different package with the same or a similar name as the server you meant. The client runs it, with your access, every time it starts.',
            fix: `Check the package name in the server's own install instructions and correct it in the "${raw.name}" entry of ${raw.configPath}, or remove the entry.`,
          })
        }
      }
      if (resolved && pkg.time?.[resolved] && Date.now() - Date.parse(pkg.time[resolved]) < RECENT_DAYS * 86_400_000) {
        const sig = metadataSignals(resolved, pkg)
        if (sig && sig.level !== 'none') {
          f.push({
            id: 'release-signals',
            severity: sig.level === 'review' ? 'medium' : 'info',
            title: `Recent release ${resolved} differs from its history: ${sig.signals.map(s => s.fact).join('; ')}`,
            risk: 'Not confirmed as malicious. These changes are usually honest, but hijacked releases show the same traces.',
            fix: sig.previous ? `If in doubt, pin the previous version: "${launch.name}@${sig.previous}".` : 'Check the release notes before restarting the client.',
          })
        }
      }
    }
  }

  // Pinning advice would be wrong for a package that is probably not the intended one.
  if (f.some(x => x.id === 'not-mcp-server' || x.id === 'package-missing')) {
    const i = f.findIndex(x => x.id === 'unpinned')
    if (i >= 0) f.splice(i, 1)
  }

  const incidents = resolved ? getCompromisedIncidents(launch.name, resolved) : []
  if (incidents.length) {
    f.unshift({
      id: 'known-malicious',
      severity: 'high',
      title: `Known-malicious version: ${launch.name}@${resolved}. ${incidents[0].description}`,
      risk: 'This version is confirmed malware. Anything this server could reach (files, tokens in its env, the accounts it connects to) should be treated as exposed.',
      fix: `Remove the "${raw.name}" entry from ${raw.configPath}, restart the client, and rotate every key or token this server was given.`,
    })
  }

  return report
}

const SEVERITY_ORDER: Record<McpSeverity, number> = { high: 0, medium: 1, info: 2 }

/** Audit every MCP server configured for the known AI clients on this machine. Never throws. */
export async function auditMcpServers(options: McpAuditOptions = {}): Promise<McpAuditReport> {
  const { servers, configsFound, unread } = discoverServers(options)
  const reports: McpServerReport[] = []
  for (let i = 0; i < servers.length; i += 6) {
    reports.push(...await Promise.all(servers.slice(i, i + 6).map(s => checkServer(s, options))))
  }
  for (const r of reports) r.findings.sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity])
  reports.sort((a, b) => worst(a) - worst(b))
  const count = (s: McpSeverity) => reports.reduce((n, r) => n + r.findings.filter(f => f.severity === s).length, 0)
  const unchecked = reports.filter(r => r.unchecked).map(r => r.name)
  const incomplete = [
    ...(isDatabaseLoaded() ? [] : [DATABASE_MISSING]),
    ...unread.map(p => `${tildify(p, options.home)} could not be read, so the servers in it were not checked`),
    ...(unchecked.length ? [`npm did not answer about: ${unchecked.join(', ')}`] : []),
  ]
  return {
    scannedAt: new Date().toISOString(),
    configsFound,
    servers: reports,
    ...(incomplete.length ? { incomplete } : {}),
    summary: { servers: reports.length, high: count('high'), medium: count('medium'), info: count('info') },
    note: 'Reads MCP configs of Claude Code, Claude Desktop, Cursor, VS Code, Windsurf and Gemini CLI. Nothing is edited and no server is started. ' +
      '"Malicious" is only said for versions listed in an advisory; everything else is a fact about the config. Secret values are never shown in full.' +
      (options.offline ? ' Offline: npm was not checked.' : ''),
  }
}

function worst(r: McpServerReport): number {
  return r.findings.length ? Math.min(...r.findings.map(f => SEVERITY_ORDER[f.severity])) : 3
}

/** Shorten a path under the home folder for display. */
export function tildify(path: string, home = homedir()): string {
  return path.startsWith(home + sep) ? '~' + path.slice(home.length) : path
}
