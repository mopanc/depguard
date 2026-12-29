/**
 * Hook for Claude Code, Codex and Gemini CLI: runs `guard` on the packages of an install command before it runs.
 *
 * An MCP tool only helps when the agent remembers to call it, and its description is paid
 * for in every session. A PreToolUse hook runs on every Bash command, costs nothing in
 * context, and says something only when there is something to say:
 *
 * - deny: the exact version is listed as malicious in an advisory (the only certainty);
 * - ask:  the package is not on the public registry (hallucinated name or a private
 *         package), a possible typosquat, critical or high vulnerabilities, suspicious install
 *         scripts, an unusual recent release, or a release younger than the wait for new
 *         releases (default 24 hours, DEPGUARD_MIN_AGE). The user decides;
 * - silent otherwise. On an error or timeout the install goes on (fail open: never break a
 *   workflow), with a message that says it was not checked.
 *
 * Low quality scores and deprecation are not reasons to interrupt: they are not security.
 */

import { existsSync, mkdirSync, readFileSync, realpathSync, writeFileSync, copyFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { delimiter, dirname, join, resolve } from 'node:path'
import { getCompromisedIncidents, isDatabaseLoaded } from './advisory-db.js'
import { guard, guardIncomplete, REMOVED_MALWARE, REMOVED_PACKAGE } from './guard.js'
import { readLockfilePackages } from './lockfile.js'
import { checkTree, describeTreeMalware, isTreeSpec } from './tree.js'
import type { TreeCheck, TreeChecker } from './tree.js'
import { npmLaunch, parseSpec } from './mcp-audit.js'
import { packageExists } from './registry.js'
import { formatAge, formatWait } from './release-age.js'
import { commandsRun, folderOf } from './scripts.js'
import type { RunCommand } from './scripts.js'
import { shellSteps } from './shell.js'
import type { FetchFn, GuardResult } from './types.js'

/** The agents whose commands can be checked before they run. */
export const AGENTS = ['claude', 'codex', 'gemini'] as const
export type Agent = typeof AGENTS[number]
export const AGENT_NAMES: Record<Agent, string> = { claude: 'Claude Code', codex: 'Codex', gemini: 'Gemini CLI' }

export interface InstallTarget { spec: string; name: string; version: string | null }

const INSTALL_VERBS: Record<string, Set<string>> = {
  npm: new Set(['install', 'i', 'add', 'isntall', 'in', 'ins', 'inst', 'insta', 'instal', 'isnt', 'isnta', 'isntal']),
  pnpm: new Set(['add', 'install', 'i']),
  yarn: new Set(['add']),
  bun: new Set(['add', 'install', 'i', 'a']),
}
/** Verbs that move an installed package to another version. */
const UPDATE_VERBS: Record<string, Set<string>> = {
  npm: new Set(['update', 'up', 'upgrade', 'udpate']),
  pnpm: new Set(['update', 'up', 'upgrade']),
  yarn: new Set(['up', 'upgrade']),
  bun: new Set(['update']),
}
/** Verbs that download create-<name> and run it. */
const CREATE_VERBS: Record<string, Set<string>> = {
  npm: new Set(['create', 'init', 'innit']),
  pnpm: new Set(['create']),
  yarn: new Set(['create']),
  bun: new Set(['create', 'c']),
}
/** Short flags that take a value in npm but are plain switches here (`pnpm add -w react`). */
const SWITCHES: Record<string, Set<string>> = {
  pnpm: new Set(['-w', '--workspace']),
  yarn: new Set(['-w', '-C', '-F']),
}
/** Flags that take a separate value, so the value is not read as a package. */
const VALUE_FLAGS = new Set([
  '--registry', '--prefix', '-w', '--workspace', '--filter', '-F', '--cwd', '-C', '--dir', '--tag', '--cache',
  '--userconfig', '--save-prefix', '--omit', '--include', '--install-strategy', '--network-concurrency',
])

function isRegistrySpec(spec: string): boolean {
  if (!spec || spec.startsWith('.') || spec.startsWith('/') || spec.startsWith('~')) return false
  // file:, link:, workspace:, git+, github:, http(s):, npm: aliases and the like
  if (/^[a-z+]+:/i.test(spec) || spec.includes('@npm:') || /\.(tgz|tar\.gz)$/.test(spec)) return false
  // user/repo GitHub shorthand
  if (!spec.startsWith('@') && spec.includes('/')) return false
  return /^(@[a-z0-9._~-]+\/)?[a-z0-9._~-]+(@[^:/]*)?$/i.test(spec)
}

const takesValue = (tool: string, flag: string): boolean => VALUE_FLAGS.has(flag) && !SWITCHES[tool]?.has(flag)

/** Drop the flags in front of a verb: `--cwd app add x` becomes `add x`. */
function skipFlags(tool: string, words: string[], extra: string[] = []): string[] {
  let i = 0
  while (i < words.length && words[i].startsWith('-')) i += takesValue(tool, words[i]) || extra.includes(words[i]) ? 2 : 1
  return words.slice(i)
}

/** Reduce the many ways to start a package manager to `<tool> <verb> ...`; null when it is not one. */
function managerCommand(words: string[]): string[] | null {
  let rest = words
  const base = (w: string | undefined) => (w ?? '').split('/').pop() ?? ''
  const manager = (w: string | undefined) => /^(npm|pnpm|yarn|yarnpkg|bun)(?:@[\w.^~-]+)?$/.exec(base(w))?.[1]
  // `corepack yarn add x` and `npx -y yarn@4 add x`
  if (base(rest[0]) === 'corepack' && manager(rest[1])) rest = rest.slice(1)
  else if (base(rest[0]) === 'npx') {
    const inner = skipFlags('npm', rest.slice(1))
    if (manager(inner[0]) && inner.length > 1) rest = inner
  }
  const found = manager(rest[0])
  if (!found) return null
  const tool = found === 'yarnpkg' ? 'yarn' : found
  const flags = rest.slice(1)
  rest = skipFlags(tool, flags)
  // `pnpm --package=x@1.0.0 dlx x` names the package before the verb
  const named = flags.slice(0, flags.length - rest.length).filter(w => w.startsWith('--package='))
  if (rest[0] === 'dlx' && named.length) return [tool, 'dlx', ...named, ...rest.slice(1)]
  if (tool === 'yarn') {
    if (rest[0] === 'global') rest = skipFlags(tool, rest.slice(1))
    else if (rest[0] === 'workspace') rest = skipFlags(tool, rest.slice(2))
    else if (rest[0] === 'workspaces' && rest[1] === 'foreach') rest = skipFlags(tool, rest.slice(2), ['--from', '--exclude', '-j', '--jobs'])
  }
  return [tool, ...rest]
}

/** The package `npm create <name>` downloads and runs. */
function createPackage(spec: string): string {
  const { name, requested } = parseSpec(spec)
  const version = requested ? `@${requested}` : ''
  if (!name.startsWith('@')) return `create-${name}${version}`
  const [scope, pkg] = name.split('/')
  return `${scope}/${pkg ? `create-${pkg}` : 'create'}${version}`
}

/** Verbs that install what the lock file lists, besides the ones in INSTALL_VERBS. */
const LOCKED_VERBS = new Set(['ci', 'clean-install', 'ic', 'install-clean', 'install-test', 'it', 'install-ci-test', 'cit', 'install'])
const TOOL_LOCKS: Record<string, string[]> = {
  npm: ['npm-shrinkwrap.json', 'package-lock.json'],
  pnpm: ['pnpm-lock.yaml'],
  yarn: ['yarn.lock'],
  bun: ['bun.lock'],
}

interface InstallSource { lockfile?: string; manifest?: string }

/** The lock files a command would install from. Reads the disk only to see which files exist. */
export function lockfilesUsed(command: string, cwd: string, home = homedir()): string[] {
  return installSources(commandsRun(command, cwd, managerCommand, home), home).flatMap(s => s.lockfile ?? [])
}

/** The lock file and package.json of each project a command would install. */
function installSources(commands: RunCommand[], home = homedir()): InstallSource[] {
  const out = new Map<string, InstallSource>()
  for (const { words, dir } of commands) {
    const managed = managerCommand(words)
    if (!managed || !dir) continue
    const [tool, verb = 'install'] = managed
    if (!LOCKED_VERBS.has(verb) && !INSTALL_VERBS[tool].has(verb)) continue
    if (words.some(w => w === '-g' || w === '--global') || words.includes('global')) continue
    let here = folderOf(words, dir, home)
    // A command run inside a project uses the lock file at its top
    let manifest: string | undefined
    while (here) {
      const found = TOOL_LOCKS[tool].map(name => join(here as string, name)).find(path => existsSync(path))
      if (!manifest && existsSync(join(here, 'package.json'))) manifest = join(here, 'package.json')
      if (found) { out.set(found, { lockfile: found, manifest }); manifest = undefined; break }
      const up = dirname(here)
      here = up === here || here === home || existsSync(join(here, '.git')) ? null : up
    }
    if (manifest) out.set(manifest, { manifest })
  }
  return [...out.values()]
}

/**
 * What package.json asks for and the lock file does not have: everything when there is no lock
 * file, or a dependency somebody just wrote in. The install picks those versions now.
 */
function unlockedSpecs({ lockfile, manifest }: InstallSource, named: Set<string>): { specs: string[]; unknown: string[] } {
  const specs: string[] = []
  const unknown: string[] = []
  if (!manifest) return { specs, unknown }
  type Deps = Record<string, string> | undefined
  type Manifest = { dependencies?: Deps; devDependencies?: Deps; optionalDependencies?: Deps }
  const read = (path: string): unknown => { try { return JSON.parse(readFileSync(path, 'utf8')) } catch { return null } }
  const all = (m: Manifest | null | undefined): Record<string, string> => ({ ...m?.devDependencies, ...m?.optionalDependencies, ...m?.dependencies })
  const locked = lockfile ? readLockfilePackages(lockfile) : []
  // A lock file that cannot be read is reported on its own
  if (!locked) return { specs, unknown }
  const names = new Set(locked.map(p => p.name))
  // npm also records what package.json asked for, which shows a version changed by hand
  const recorded = lockfile?.endsWith('.json') && dirname(lockfile) === dirname(manifest)
    ? all((read(lockfile) as { packages?: Record<string, Manifest> } | null)?.packages?.['']) : undefined
  for (const [name, range] of Object.entries(all(read(manifest) as Manifest | null))) {
    if (typeof range !== 'string' || named.has(name)) continue
    if (names.has(name) && (!recorded || recorded[name] === undefined || recorded[name] === range)) continue
    if (/^(?:workspace|file|link|portal|catalog):/.test(range) || /^[.~]?\//.test(range)) continue
    const alias = /^npm:(.+)$/.exec(range)?.[1]
    const spec = alias ?? (range.trim() ? `${name}@${range.trim()}` : name)
    // In a lock file an alias is under the name of the package it points to
    if (alias && names.has(parseSpec(alias).name)) continue
    if (isTreeSpec(spec)) specs.push(spec)
    else if (!lockfile) unknown.push(`${name} (${range})`)
  }
  return { specs, unknown }
}

/** Known malicious versions a lock file would install. Packages named in the command are left out: it may be replacing them. */
function lockedMalware(lockfiles: string[], named: Set<string>): { found: string[]; unread: string[] } {
  const found: string[] = []
  const unread: string[] = []
  for (const path of lockfiles) {
    const packages = readLockfilePackages(path)
    if (!packages) { unread.push(path); continue }
    const seen = new Set<string>()
    for (const { name, version } of packages) {
      const spec = `${name}@${version}`
      if (named.has(name) || seen.has(spec)) continue
      seen.add(spec)
      const incident = getCompromisedIncidents(name, version)[0]
      if (incident) found.push(`${path} lists ${spec}, a known malicious version: ${incident.description.replace(/\.+$/, '')}`)
    }
  }
  return { found, unread }
}

/** The registry packages an (agent-written) shell command would install or run. */
export function extractInstalls(command: string): InstallTarget[] {
  return installsOf(shellSteps(command).flatMap(step => typeof step === 'string' || !step.words.length ? [] : [{ words: step.words }]))
}

/** True when npx would find the program without downloading it: in the project, or installed globally. */
function installedProgram(name: string, dir: string): boolean {
  for (let here = dir; ; here = dirname(here)) {
    if (existsSync(join(here, 'node_modules', '.bin', name))) return true
    if (dirname(here) === here) break
  }
  return (process.env.PATH ?? '').split(delimiter).some(folder => {
    if (!folder || /[\\/]node_modules[\\/]\.bin$/.test(folder)) return false
    try { return /[\\/]node_modules[\\/]/.test(realpathSync(join(folder, name))) } catch { return false }
  })
}

/** From git or a web address, or with a name only the shell knows: depguard cannot look it up. */
function outsideNpm(spec: string): boolean {
  if (/^\$(?:PWD|HOME)\//.test(spec)) return false
  if (/[$`]/.test(spec)) return true
  const source = spec.replace(/^(?:@[^/@]+\/)?[^/@:]+@(?=[a-z+]+:)/i, '')
  return /^(?:git|git\+[a-z]+|https?|ssh|github|gitlab|bitbucket|gist):/i.test(source) || /^git@/.test(source) || /^[\w-][\w.-]*\/[\w.-]+(?:#.*)?$/.test(source)
}

/** `skipped` receives what would be installed and cannot be checked. */
function installsOf(commands: Array<Pick<RunCommand, 'words'> & { dir?: string | null }>, skipped?: Set<string>): InstallTarget[] {
  const out = new Map<string, InstallTarget>()
  for (const { words: command, dir } of commands) {
    let words = command
    const managed = managerCommand(words)
    if (managed) words = managed
    // `npm exec x` and `npm x x` are npx
    if (managed?.[0] === 'npm' && (managed[1] === 'exec' || managed[1] === 'x')) words = ['npx', ...managed.slice(2)]
    const tool = words[0].split('/').pop() ?? ''
    const add = (spec: string) => {
      const { name, requested } = parseSpec(spec)
      out.set(spec, { spec, name, version: requested })
    }

    // npx / pnpm dlx / yarn dlx / bunx run a package: same check as an install.
    const launch = npmLaunch(words[0], words.slice(1))
    if (launch) {
      // `npx tsc` usually runs a binary already installed in the project. When it is not there,
      // npm downloads the package, and without a terminal (an agent) it does not ask first.
      // Only the flags before the name are for npx: in `npx tsc -p .` the -p is for tsc.
      const own = words.slice(0, words.includes(launch.spec) ? words.indexOf(launch.spec) : undefined)
      const downloads = own.some(w => w === '-y' || w === '--yes' || w === '-p' || w.startsWith('--package')) || launch.requested !== null || tool === 'bunx' || words[1] === 'dlx' || (!!dir && !installedProgram(launch.name, dir))
      if (downloads && isRegistrySpec(launch.spec)) out.set(launch.spec, { spec: launch.spec, name: launch.name, version: launch.requested })
      else if (outsideNpm(launch.spec)) skipped?.add(launch.spec)
      // `npx -p a -p b tool` downloads both
      for (let i = 1; i < words.length && words[i].startsWith('-') && words[i] !== '--'; i++) {
        const more = words[i].startsWith('--package=') ? words[i].slice('--package='.length) : words[i] === '-p' || words[i] === '--package' ? words[++i] : undefined
        if (more && isRegistrySpec(more)) add(more)
        else if (more && outsideNpm(more)) skipped?.add(more)
      }
      continue
    }
    if (!managed) continue

    const verb = words[1] ?? ''
    const rest = words.slice(2)
    if (CREATE_VERBS[tool].has(verb)) {
      // Only the first name is a package; the rest goes to the program it runs.
      const spec = skipFlags(tool, rest)[0]
      if (spec && (isRegistrySpec(spec) || /^@[a-z0-9._~-]+(@[\w.-]+)?$/i.test(spec))) add(createPackage(spec))
      continue
    }
    const update = UPDATE_VERBS[tool].has(verb)
    if (!update && !INSTALL_VERBS[tool].has(verb)) continue
    // An update stays inside the range of package.json, so a bare name does not say which version
    // comes. `yarn up` and --latest do move to the latest one.
    const toLatest = (tool === 'yarn' && verb === 'up') || rest.includes('--latest') || (tool === 'pnpm' && rest.includes('-L'))
    for (let i = 0; i < rest.length; i++) {
      const w = rest[i]
      if (w.startsWith('-')) { if (takesValue(tool, w)) i++; continue }
      // `foo@npm:bar@1` installs bar under the name foo: bar is what has to be checked.
      const spec = /^(?:@[^/]+\/)?[^@/]+@npm:(.+)$/.exec(w)?.[1] ?? w
      if (!isRegistrySpec(spec)) { if (outsideNpm(spec)) skipped?.add(spec); continue }
      if (update && !toLatest && parseSpec(spec).requested === null) continue
      add(spec)
    }
  }
  return [...out.values()]
}

export interface HookVerdict {
  decision: 'deny' | 'ask' | null
  reason: string
  /** The packages the question is about, as they were written. */
  asked?: string[]
}

/** Turn guard results into the hook's answer. Only security reasons interrupt. */
export function verdictFor(results: Array<{ target: InstallTarget; result: GuardResult; missing: boolean }>): HookVerdict {
  const deny: string[] = []
  const ask: string[] = []
  const asked: string[] = []
  let removedMalware = false
  for (const { target, result, missing } of results) {
    const r = result
    const known = r.reasons.find(x => x.startsWith('KNOWN COMPROMISED'))
    if (known) { deny.push(`${target.spec}: ${known.replace('KNOWN COMPROMISED: ', 'known malicious version: ').replace(/\.+$/, '')}`); continue }
    const why: string[] = []
    const n = (x: number) => x.toLocaleString('en-US')
    const ver = r.version ? `${target.name}@${r.version}` : target.spec
    const removed = missing && r.reasons.includes(REMOVED_MALWARE)
    if (removed) removedMalware = true
    if (removed) why.push('npm no longer has this package, and versions of it are on record as malware. Do not install it, unless it is a private package of yours with the same name')
    else if (missing && r.reasons.includes(REMOVED_PACKAGE)) why.push('it was removed from npm, and no version is left. A private package of yours: allow it. Otherwise do not install it')
    else if (missing) why.push('not on the public npm registry. A private package of yours: allow it. Otherwise the name was probably made up: do not install it')
    if (r.possibleTyposquat && r.similarTo.length) {
      const facts = [
        r.auditSummary?.weeklyDownloads !== undefined ? `${n(r.auditSummary.weeklyDownloads)} downloads last week` : null,
        r.firstPublished ? `first published ${r.firstPublished.slice(0, 10)}` : null,
      ].filter(Boolean).join(', ')
      why.push(`name close to ${r.similarTo.slice(0, 3).join(', ')}${facts ? ` (${target.name}: ${facts})` : ''}. If you meant ${r.similarTo[0]}, install that instead`)
    }
    const crit = r.auditSummary?.critical ?? 0
    const high = r.auditSummary?.high ?? 0
    if (crit || high) {
      const count = [crit ? `${crit} critical` : '', high ? `${high} high` : ''].filter(Boolean).join(' and ')
      const top = r.auditSummary?.topVulnerability
      const detail = top ? `, the worst: "${top.title}" (${top.severity}, ${top.patched ? `fixed in ${top.patched}` : 'no fixed version listed'}, ${top.url})` : ''
      why.push(`${target.version && target.version === r.version ? 'this version' : ver} has ${count} severity vulnerabilit${crit + high === 1 ? 'y' : 'ies'}${detail}${top?.patched ? '. Install a fixed version' : ''}`)
    }
    if (r.auditSummary?.scriptAnalysisSuspicious) {
      const risk = r.auditSummary.scriptRisk
      why.push(risk ? `its ${risk.script} script: ${risk.description.replace(/\.$/, '')}. Read the script before allowing it` : 'suspicious install script. Read it before allowing it')
    }
    if (r.releaseSignals?.level === 'review') {
      why.push(`unusual recent release, not confirmed as malicious (${r.releaseSignals.signals.map(s => s.fact).join('; ')})${r.releaseSignals.previous ? `. Safer: pin ${target.name}@${r.releaseSignals.previous}` : ''}`)
    }
    const age = r.releaseAge
    if (age?.tooNew && !age.fixesVulnerabilities) {
      why.push(`${age.version} was published ${formatAge(age.ageHours)} ago, inside depguard's ${formatWait(age.minAgeHours)} wait for new releases (hijacked releases are often identified in their first day)${age.previous ? `. Safer: pin ${target.name}@${age.previous}` : ''}`)
    }
    if (why.length) asked.push(target.spec)
    if (why.length) ask.push(`${target.spec}: ${why.join('; ')}`)
  }
  if (deny.length) return { decision: 'deny', reason: denyReason(deny) }
  if (ask.length) return { decision: 'ask', reason: `depguard: ${ask.join(' | ')}. ${removedMalware ? 'You decide' : 'Nothing is confirmed malicious; you decide'}.`, asked }
  return { decision: null, reason: '' }
}

/** The install goes on, but the person sees that nobody checked it: silence would look like a pass. */
function notChecked(specs: string[], why = 'npm did not answer'): string {
  return JSON.stringify({ systemMessage: `depguard could not check ${specs.join(', ')}: ${why}. The install was not stopped.` })
}

/** Add what was left out to an answer, whatever that answer is. */
function withSkipped(json: string | null, specs: string[]): string {
  const answer = JSON.parse(json ?? '{}') as { systemMessage?: string; hookSpecificOutput?: unknown }
  // The reader leaves `$()` where the shell would put the output of a command or a ${variable}
  const names = new Set(specs.map(s => s.includes('$()') ? 'a package whose name only the shell knows' : s))
  const note = `depguard did not check ${[...names].join(', ')}: it looks up packages of the public npm registry by name.${answer.hookSpecificOutput ? '' : ' The install was not stopped.'}`
  return JSON.stringify({ ...answer, systemMessage: answer.systemMessage ? `${answer.systemMessage} ${note}` : note })
}

/** Run the checks for a Claude Code PreToolUse payload. Returns the JSON to print, or null to stay silent. */
export async function runHook(payload: unknown, options: HookOptions = {}): Promise<string | null> {
  const agent = options.agent ?? 'claude'
  const p = payload as { tool_name?: string; cwd?: unknown; tool_input?: { command?: unknown; dir_path?: unknown } }
  if (p?.tool_name !== (agent === 'gemini' ? 'run_shell_command' : 'Bash') || typeof p.tool_input?.command !== 'string') return null
  const command = p.tool_input.command
  const base = typeof p.cwd === 'string' ? p.cwd : process.cwd()
  // Gemini CLI names the folder of the command apart from the folder of the session
  const cwd = agent === 'gemini' && typeof p.tool_input.dir_path === 'string' ? resolve(base, p.tool_input.dir_path) : base
  const skipped = new Set<string>()
  const found = await checkCommand(command, cwd, { ...options, agent, skipped })
  const out = skipped.size ? withSkipped(found, [...skipped]) : found
  return out === null ? null : answerFor(agent, out)
}

export interface HookOptions { fetcher?: FetchFn; budgetMs?: number; tree?: TreeChecker; agent?: Agent }

/** Codex and Gemini CLI cannot ask the user. After the user agrees, the agent repeats the command with this in front. */
const APPROVE = 'DEPGUARD_APPROVED'

/**
 * Packages approved for every command that installs them. The approval has to be set for the
 * install itself, in front of it or with `export` before it, in the line the agent typed.
 * The same words in an echo, a comment or a script of the repository approve nothing.
 */
function approvedIn(commands: RunCommand[]): Set<string> {
  const approved = new Set<string>()
  const refused = new Set<string>()
  for (const c of commands) {
    const last = (c.env ?? []).filter(w => w.startsWith(`${APPROVE}=`)).at(-1)
    const names = new Set(last?.slice(APPROVE.length + 1).split(','))
    for (const { spec } of installsOf([c])) (names.has(spec) ? approved : refused).add(spec)
  }
  return new Set([...approved].filter(spec => !refused.has(spec)))
}

/**
 * Say it in the words of each agent. Only Claude Code can put a question to the user: Codex
 * reports an error and runs the command when a hook answers "ask", which protects nobody.
 * There, a question stops the command and tells the agent to put it to the user.
 */
function answerFor(agent: Agent, json: string): string {
  if (agent === 'claude') return json
  const out = JSON.parse(json) as { systemMessage?: string; hookSpecificOutput?: { permissionDecision: string; permissionDecisionReason: string }; asked?: string[] }
  const h = out.hookSpecificOutput
  if (!h) return json
  const reason = h.permissionDecision === 'ask'
    ? `${h.permissionDecisionReason.replace(/; you decide\.$|\. You decide\.$/, '.')} Stopped so that the user can decide. Show them this and wait for their answer. Only if they agree, run the same command with ${APPROVE}=${(out.asked ?? []).join(',')} in front of the install.`
    : h.permissionDecisionReason
  return agent === 'gemini' ? JSON.stringify({ decision: 'deny', reason }) : decisionJson('deny', reason)
}

async function checkCommand(command: string, cwd: string, options: HookOptions & { skipped: Set<string> }): Promise<string | null> {
  const commands = commandsRun(command, cwd, managerCommand)
  const targets = installsOf(commands.filter(c => !c.project), options.skipped)
  // Claude Code asks the user itself, so there nothing is approved by text
  const approved = options.agent === 'claude' ? new Set<string>() : approvedIn(commands.filter(c => !c.project))
  // `npm run build` and `make` run all day: what they install is compared with known malware
  // only, so that the same question does not come back every time.
  const daily = new Map<string, InstallTarget[]>()
  for (const file of new Set(commands.flatMap(c => c.project && c.file ? [c.file] : []))) {
    const found = installsOf(commands.filter(c => c.project && c.file === file)).filter(t => !targets.some(x => x.spec === t.spec))
    if (found.length) daily.set(file, found)
  }
  const sources = installSources(commands)
  if (!targets.length && !sources.length && !daily.size) return null
  const lockfiles = sources.flatMap(s => s.lockfile ?? [])
  const named = new Set(targets.map(t => t.name))
  const fetcher = options.fetcher ?? globalThis.fetch

  // The malware list is on this machine. Ask it first about every exact version, so that a long
  // command or a slow network cannot make a known malicious version go by unchecked.
  const known = [...targets, ...[...daily.values()].flat()].flatMap(t => {
    const incident = t.version ? getCompromisedIncidents(t.name, t.version.replace(/^[v=]/, ''))[0] : undefined
    return incident ? [`${t.spec}: known malicious version: ${incident.description.replace(/\.+$/, '')}`] : []
  })
  if (known.length) return decisionJson('deny', denyReason(known))

  const locked = lockedMalware(lockfiles, named)
  if (locked.found.length) {
    const more = locked.found.length > 5 ? ` | and ${locked.found.length - 5} more` : ''
    return decisionJson('deny', `depguard: ${locked.found.slice(0, 5).join(' | ')}${more}. Do not install from this lock file. First move the package to a clean version by name (for example: npm install <package>@<clean version>), or update the one that brings it. Then run depguard-cli exposure: it may already be on this machine.`)
  }
  const treeCheck = options.tree ?? (options.fetcher ? undefined : checkTree)
  const unlocked = [
    ...sources.map(s => ({ ...unlockedSpecs(s, named), manifest: s.manifest as string })),
    ...[...daily].map(([manifest, found]) => ({ manifest, unknown: [] as string[], specs: found.map(t => t.version ? `${t.name}@${t.version}` : t.name) })),
  ]
  // An exact version is looked up here: npm may have removed it, and then cannot say what it brings
  const written = unlocked.flatMap(u => u.specs.flatMap(spec => {
    const { name, requested } = parseSpec(spec)
    const incident = requested ? getCompromisedIncidents(name, requested.replace(/^[v=]+/, ''))[0] : undefined
    return incident ? [`${u.manifest} asks for ${spec}, a known malicious version: ${incident.description.replace(/\.+$/, '')}`] : []
  }))
  if (written.length) return decisionJson('deny', `depguard: ${written.slice(0, 5).join(' | ')}. Do not install this project. Change the version in package.json first.`)
  const manifestWork = Promise.all(unlocked.filter(u => u.specs.length).map(async u => ({ ...u, tree: await treeCheck?.(u.specs) })))
  const manifestResult = async (): Promise<{ deny: string | null; unread: string[] }> => {
    const late = new Promise<null>(resolve => setTimeout(() => resolve(null), options.budgetMs ?? 45_000).unref())
    const done = await Promise.race([manifestWork, late]).catch(() => null)
    const bad = (done ?? []).flatMap(u => (u.tree?.malware ?? []).map(m => `${u.manifest}: ${describeTreeMalware(m)}`))
    const unread = unlocked.filter(u => u.unknown.length || u.specs.length && (!done || done.some(d => d.manifest === u.manifest && d.tree?.checked === false))).map(u => u.manifest)
    return { deny: bad.length ? decisionJson('deny', `depguard: ${bad.slice(0, 5).join(' | ')}. Do not install it. Change the version in that file, or the package that brings it.`) : null, unread }
  }
  if (!targets.length) {
    if (!isDatabaseLoaded()) return notChecked([...sources.map(s => s.lockfile ?? s.manifest ?? ''), ...daily.keys()], 'its list of known malware is missing. Reinstall depguard')
    const { deny, unread } = await manifestResult()
    if (deny) return deny
    if (locked.unread.length) return notChecked(locked.unread, 'the lock file could not be read')
    return unread.length ? notChecked(unread, 'npm could not work out every package it would install') : null
  }

  // What the packages would bring, worked out by npm at the same time as the checks below
  let tree: TreeCheck | undefined
  const treeWork = treeCheck?.(targets.map(t => t.version ? `${t.name}@${t.version}` : t.name)).then(t => { tree = t })
  const treeDeny = () => tree?.malware.length ? decisionJson('deny', denyReason(tree.malware.map(describeTreeMalware))) : null

  const work = inBatches(targets, 10, async target => {
    const result = await guard(target.version ? `${target.name}@${target.version}` : target.name, { fetcher })
    const missing = !result.exists && (await packageExists(target.name, fetcher)) === false
    return { target, result, missing }
  })
  const timeout = new Promise<null>(resolve => setTimeout(() => resolve(null), options.budgetMs ?? 45_000).unref())
  const results = await Promise.race([Promise.all([work, treeWork]).then(([r]) => r), timeout]).catch(() => null)
  const denied = treeDeny() ?? (await manifestResult()).deny
  if (denied) return denied
  if (!results) return notChecked(targets.map(t => t.spec))

  // Known malware is refused above and in verdictFor whatever was approved
  const v = verdictFor(results.filter(({ target, result }) => !approved.has(target.spec) || result.reasons.some(x => x.startsWith('KNOWN COMPROMISED'))))
  if (!v.decision) {
    const unknown = results.filter(({ result }) => guardIncomplete(result) || !isDatabaseLoaded())
    const why = !isDatabaseLoaded() ? 'its list of known malware is missing. Reinstall depguard' : undefined
    if (unknown.length) return notChecked(unknown.map(r => r.target.spec), why)
    return tree?.checked === false ? notChecked(targets.map(t => t.spec), 'npm could not work out which other packages it brings') : null
  }
  if (v.decision === 'ask' && options.agent && options.agent !== 'claude') return JSON.stringify({ ...JSON.parse(decisionJson('ask', v.reason)), asked: v.asked })
  return decisionJson(v.decision, v.reason)
}

function decisionJson(decision: 'deny' | 'ask', reason: string): string {
  return JSON.stringify({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: decision, permissionDecisionReason: reason } })
}

const denyReason = (deny: string[]): string => `depguard: ${deny.join(' | ')}. Do not install it; pick another version or package.`

/** Every item, a few at a time, so a long command does not flood npm. Results keep their order. */
async function inBatches<T, R>(items: T[], size: number, run: (item: T) => Promise<R>): Promise<R[]> {
  const out: R[] = []
  for (let i = 0; i < items.length; i += size) out.push(...await Promise.all(items.slice(i, i + size).map(run)))
  return out
}

// --- install / uninstall into Claude Code settings ------------------------------------

const MARKER = 'depguard-cli'

export function hookCommand(version: string, agent: Agent = 'claude'): string {
  // Plain sh filters out commands that cannot install anything, not even through a script, so
  // most Bash calls cost a few milliseconds and never start Node.
  return `/bin/sh -c 'i=$(cat); case "$i" in *npm*|*npx*|*yarn*|*bun*|*.sh*|*make*|*bash*|*\\"./*|*\\&\\ ./*|*\\;\\ ./*) printf "%s" "$i" | npx -y ${MARKER}@${version} hook${agent === 'claude' ? '' : ` --agent ${agent}`} ;; esac'`
}

type HookEntry = { matcher?: string; hooks?: Array<{ type?: string; command?: string; timeout?: number }> }

export function settingsPath(scope: 'user' | 'project', cwd = process.cwd(), home = homedir(), agent: Agent = 'claude'): string {
  if (agent === 'codex') return join(scope === 'project' ? join(cwd, '.codex') : home === homedir() && process.env.CODEX_HOME ? process.env.CODEX_HOME : join(home, '.codex'), 'hooks.json')
  if (agent === 'gemini') return join(scope === 'project' ? cwd : home, '.gemini', 'settings.json')
  if (scope === 'project') return join(cwd, '.claude', 'settings.json')
  // Claude Code reads user settings from CLAUDE_CONFIG_DIR when it is set; an explicit home (tests) wins.
  const configDir = home === homedir() && process.env.CLAUDE_CONFIG_DIR ? process.env.CLAUDE_CONFIG_DIR : join(home, '.claude')
  return join(configDir, 'settings.json')
}

const HOOK_IN_SETTINGS = /depguard-cli@[^"']* hook/
/** The depguard plugin enabled in settings (`enabledPlugins: { "depguard@<marketplace>": true }`) brings the same hook. */
const PLUGIN_ENABLED = /"depguard@[^"]+"\s*:\s*true/

/** True when a depguard hook, or the depguard plugin, is in the user, project or local Claude Code settings. Unreadable files count as no hook. */
export function isHookInstalled(home = homedir(), cwd = process.cwd()): boolean {
  const files = [settingsPath('user', cwd, home), settingsPath('project', cwd, home), join(cwd, '.claude', 'settings.local.json')]
  for (const file of files) {
    try {
      if (!existsSync(file)) continue
      const text = readFileSync(file, 'utf8')
      if (HOOK_IN_SETTINGS.test(text) || PLUGIN_ENABLED.test(text)) return true
    } catch { /* unreadable: look at the next one */ }
  }
  return false
}

/** Claude Code identifies itself as "claude-code" in the MCP initialize request. */
export function isClaudeCodeClient(clientName: unknown): boolean {
  return typeof clientName === 'string' && /^claude[- ]?code$/i.test(clientName.trim())
}

/**
 * One line added to the first guard answer of an MCP session in Claude Code when
 * no hook is installed. Addressed to the model: tell the user, never install it
 * unasked (installing edits the user's settings).
 */
export function hookTip(version: string): string {
  return `depguard note for the user (mention once, only if useful): depguard can check every npm, pnpm, yarn and bun install before Claude Code runs it, with no context cost, via \`npx -y depguard-cli@${version} hook install\`. Do not run it unless the user agrees: it edits ~/.claude/settings.json (backed up first; \`hook uninstall\` undoes it).`
}

/** The event before a command runs, and how each agent names it and its shell. Gemini CLI counts in milliseconds. */
const EVENTS: Record<Agent, { event: string; matcher: string; timeout: number }> = {
  claude: { event: 'PreToolUse', matcher: 'Bash', timeout: 60 },
  codex: { event: 'PreToolUse', matcher: '^Bash$', timeout: 60 },
  gemini: { event: 'BeforeTool', matcher: '^run_shell_command$', timeout: 60_000 },
}

/** Add (or replace) the depguard hook. Keeps every other setting; backs the file up first. */
export function installHook(path: string, version: string, agent: Agent = 'claude'): { path: string; backup: string | null } {
  let settings: Record<string, unknown> = {}
  let backup: string | null = null
  if (existsSync(path)) {
    const raw = readFileSync(path, 'utf8')
    try {
      settings = raw.trim() ? (JSON.parse(raw) as Record<string, unknown>) : {}
    } catch {
      throw new Error(`${path} is not valid JSON; fix it first, nothing was changed`)
    }
    backup = `${path}.depguard-backup`
    copyFileSync(path, backup)
  } else {
    mkdirSync(dirname(path), { recursive: true })
  }
  const { event, matcher, timeout } = EVENTS[agent]
  const hooks = (settings.hooks ?? {}) as Record<string, HookEntry[]>
  const pre = (hooks[event] ?? []).filter(e => !e.hooks?.some(h => h.command?.includes(`${MARKER}@`) && h.command.includes(' hook')))
  pre.push({ matcher, hooks: [{ type: 'command', command: hookCommand(version, agent), timeout }] })
  settings.hooks = { ...hooks, [event]: pre }
  writeFileSync(path, JSON.stringify(settings, null, 2) + '\n')
  return { path, backup }
}

/** Remove the depguard hook. Returns false when it was not installed. */
export function uninstallHook(path: string, agent: Agent = 'claude'): boolean {
  const { event } = EVENTS[agent]
  if (!existsSync(path)) return false
  const settings = JSON.parse(readFileSync(path, 'utf8')) as Record<string, unknown>
  const hooks = (settings.hooks ?? {}) as Record<string, HookEntry[]>
  const before = hooks[event] ?? []
  const after = before.filter(e => !e.hooks?.some(h => h.command?.includes(`${MARKER}@`) && h.command.includes(' hook')))
  if (after.length === before.length) return false
  if (after.length) hooks[event] = after
  else Reflect.deleteProperty(hooks, event)
  settings.hooks = hooks
  if (!Object.keys(hooks).length) delete settings.hooks
  writeFileSync(path, JSON.stringify(settings, null, 2) + '\n')
  return true
}
