/**
 * `depguard check`: is this project set up to resist a supply-chain attack?
 *
 * Reads the project's own configuration and reports facts, each with the one line that
 * fixes it. Nothing is fetched and nothing is changed. The questions:
 *
 *   1. Is the lock file committed? Without it, every install can resolve to a newer version.
 *   2. Does the package manager wait before installing brand-new releases (the window in
 *      which most hijacked releases were caught and pulled)?
 *   3. Do dependencies run install scripts (the way most npm malware executes)?
 *   4. Does CI install exactly what the lock file says?
 *   5. Does Claude Code check installs before running them (depguard hook or plugin)?
 *
 * Only what can be read from files is claimed. When a version cannot be told (for example
 * which pnpm runs here), the item says so instead of guessing.
 */

import { existsSync, readFileSync, readdirSync } from 'node:fs'
import { execFileSync } from 'node:child_process'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'
import { isHookInstalled } from './hook.js'

export type PackageManager = 'npm' | 'pnpm' | 'yarn' | 'yarn-classic' | 'bun'
export type CheckStatus = 'ok' | 'fix' | 'info'

export interface CheckItem {
  id: 'lockfile' | 'cooldown' | 'install-scripts' | 'ci-install' | 'agent-hook'
  title: string
  status: CheckStatus
  /** What was found, as a fact. */
  fact: string
  /** The line that fixes it, when status is `fix`. */
  fix?: string
}

export interface CheckReport {
  path: string
  packageManager: PackageManager
  /** How the package manager was told: a lock file, `packageManager` in package.json, or a default. */
  detectedFrom: string
  items: CheckItem[]
  summary: { ok: number; fix: number; info: number }
  /** Set when there was nothing to check, for example a folder without package.json. */
  note?: string
}

export interface CheckOptions {
  /** Home folder, for user-level config files. Tests pass a temporary one. */
  home?: string
}

const LOCKS: Array<[string, PackageManager]> = [
  ['pnpm-lock.yaml', 'pnpm'],
  ['bun.lock', 'bun'],
  ['bun.lockb', 'bun'],
  ['yarn.lock', 'yarn'],
  ['package-lock.json', 'npm'],
  ['npm-shrinkwrap.json', 'npm'],
]

function read(path: string): string | null {
  try { return existsSync(path) ? readFileSync(path, 'utf8') : null } catch { return null }
}

function packageJson(dir: string): Record<string, unknown> | null {
  const text = read(join(dir, 'package.json'))
  if (!text) return null
  try { return JSON.parse(text) as Record<string, unknown> } catch { return null }
}

/** `name@major...` from package.json's `packageManager` field. */
function declaredManager(pkg: Record<string, unknown> | null): { name: string; major: number | null } | null {
  const pm = typeof pkg?.packageManager === 'string' ? pkg.packageManager : null
  const m = pm ? /^(npm|pnpm|yarn|bun)@(\d+)?/.exec(pm) : null
  return m ? { name: m[1], major: m[2] ? Number(m[2]) : null } : null
}

/** `key=value` from an .npmrc-style file (last one wins, comments ignored). */
function iniValue(text: string | null, key: string): string | null {
  if (!text) return null
  let value: string | null = null
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim()
    if (!line || line.startsWith('#') || line.startsWith(';')) continue
    const m = /^([^=\s]+)\s*=\s*(.*)$/.exec(line)
    if (m && m[1] === key) value = m[2].trim().replace(/^["']|["']$/g, '')
  }
  return value
}

/** A top-level `key: value` from a YAML file. Enough for flat settings files. */
function yamlValue(text: string | null, key: string): string | null {
  if (!text) return null
  const m = new RegExp(`^${key}\\s*:\\s*(.+?)\\s*(?:#.*)?$`, 'm').exec(text)
  return m ? m[1].replace(/^["']|["']$/g, '') : null
}

/** `key = value` inside the `[install]` table of bunfig.toml. */
function bunInstallValue(text: string | null, key: string): string | null {
  if (!text) return null
  let inInstall = false
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.replace(/#.*$/, '').trim()
    if (/^\[.*\]$/.test(line)) { inInstall = line === '[install]'; continue }
    const m = inInstall ? new RegExp(`^${key}\\s*=\\s*(.+)$`).exec(line) : null
    if (m) return m[1].trim().replace(/^["']|["']$/g, '')
  }
  return null
}

const isOff = (v: string | null) => v === null || /^(0|0[a-z]*|false|""|'')$/i.test(v.trim())

function detectManager(dir: string, pkg: Record<string, unknown> | null): { pm: PackageManager; from: string; lock: string | null } {
  const declared = declaredManager(pkg)
  const yarnBerry = (major: number | null) => existsSync(join(dir, '.yarnrc.yml')) || (major !== null && major >= 2)
  for (const [file, pm] of LOCKS) {
    if (!existsSync(join(dir, file))) continue
    if (pm === 'yarn') return { pm: yarnBerry(declared?.name === 'yarn' ? declared.major : null) ? 'yarn' : 'yarn-classic', from: file, lock: file }
    return { pm, from: file, lock: file }
  }
  if (declared) {
    const pm = declared.name === 'yarn' ? (yarnBerry(declared.major) ? 'yarn' : 'yarn-classic') : declared.name as PackageManager
    return { pm, from: 'packageManager in package.json', lock: null }
  }
  return { pm: 'npm', from: 'no lock file, npm assumed', lock: null }
}

function git(dir: string, args: string[]): string | null {
  try {
    return execFileSync('git', args, { cwd: dir, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout: 5000 }).trim()
  } catch { return null }
}

function checkLockfile(dir: string, lock: string | null): CheckItem {
  const title = 'Lock file'
  if (!lock) {
    return { id: 'lockfile', title, status: 'fix', fact: 'No lock file: every install can resolve to a different, newer version of each dependency', fix: 'Run your package manager\'s install once and commit the lock file it writes' }
  }
  if (git(dir, ['rev-parse', '--is-inside-work-tree']) !== 'true') {
    return { id: 'lockfile', title, status: 'info', fact: `${lock} exists; not a git repository, so whether it is committed cannot be told` }
  }
  if (git(dir, ['ls-files', '--error-unmatch', lock]) === null) {
    return { id: 'lockfile', title, status: 'fix', fact: `${lock} exists but is not committed, so CI and other machines resolve versions on their own`, fix: `git add ${lock}` }
  }
  return { id: 'lockfile', title, status: 'ok', fact: `${lock} is committed` }
}

function checkCooldown(dir: string, home: string, pm: PackageManager): CheckItem {
  const title = 'Wait for new releases'
  const found = (where: string, value: string, unit: string) =>
    ({ id: 'cooldown' as const, title, status: 'ok' as const, fact: `Set to ${value}${unit} (${where})` })
  if (pm === 'npm') {
    for (const [where, file] of [['project .npmrc', join(dir, '.npmrc')], ['~/.npmrc', join(home, '.npmrc')]] as const) {
      const v = iniValue(read(file), 'min-release-age')
      if (!isOff(v)) return found(where, v as string, /^\d+$/.test(v as string) ? ' days' : '')
    }
    return { id: 'cooldown', title, status: 'fix', fact: 'npm installs a release the minute it is published', fix: 'npm config set min-release-age 1 --location=project   (npm 11.10 or later; the value is in days)' }
  }
  if (pm === 'pnpm') {
    const v = yamlValue(read(join(dir, 'pnpm-workspace.yaml')), 'minimumReleaseAge')
    if (!isOff(v)) return found('pnpm-workspace.yaml', v as string, /^\d+$/.test(v as string) ? ' minutes' : '')
    const n = iniValue(read(join(dir, '.npmrc')), 'minimum-release-age')
    if (!isOff(n)) return found('project .npmrc', n as string, /^\d+$/.test(n as string) ? ' minutes' : '')
    return { id: 'cooldown', title, status: 'fix', fact: 'Not set in the project, so it depends on the pnpm version each machine runs', fix: 'Add to pnpm-workspace.yaml:  minimumReleaseAge: 1440   (pnpm 10.16 or later; the value is in minutes)' }
  }
  if (pm === 'yarn') {
    for (const [where, file] of [['.yarnrc.yml', join(dir, '.yarnrc.yml')], ['~/.yarnrc.yml', join(home, '.yarnrc.yml')]] as const) {
      const v = yamlValue(read(file), 'npmMinimalAgeGate')
      if (!isOff(v)) return found(where, v as string, /^\d+$/.test(v as string) ? ' minutes' : '')
    }
    return { id: 'cooldown', title, status: 'fix', fact: 'Not set in the project, so it depends on the Yarn version each machine runs', fix: 'yarn config set npmMinimalAgeGate 1d   (Yarn 4.10 or later)' }
  }
  if (pm === 'yarn-classic') {
    return { id: 'cooldown', title, status: 'info', fact: 'Yarn 1 has no wait for new releases. depguard\'s Claude Code hook still waits 24 hours for the packages an install names' }
  }
  for (const [where, file] of [['bunfig.toml', join(dir, 'bunfig.toml')], ['~/.bunfig.toml', join(home, '.bunfig.toml')]] as const) {
    const v = bunInstallValue(read(file), 'minimumReleaseAge')
    if (!isOff(v)) return found(where, v as string, /^\d+$/.test(v as string) ? ' seconds' : '')
  }
  return { id: 'cooldown', title, status: 'fix', fact: 'Bun installs a release the minute it is published', fix: 'Add to bunfig.toml, under [install]:  minimumReleaseAge = 86400   (Bun 1.3 or later; the value is in seconds)' }
}

function checkInstallScripts(dir: string, home: string, pm: PackageManager, pkg: Record<string, unknown> | null): CheckItem {
  const title = 'Install scripts'
  const ok = (fact: string): CheckItem => ({ id: 'install-scripts', title, status: 'ok', fact })
  if (pm === 'npm') {
    for (const [where, file] of [['project .npmrc', join(dir, '.npmrc')], ['~/.npmrc', join(home, '.npmrc')]] as const) {
      if (iniValue(read(file), 'ignore-scripts') === 'true') return ok(`ignore-scripts=true (${where}): dependencies cannot run code at install`)
    }
    return { id: 'install-scripts', title, status: 'fix', fact: 'npm runs the install scripts of every dependency, which is how most npm malware runs', fix: 'npm config set ignore-scripts true --location=project   (a package that must build on install then needs: npm rebuild <name>)' }
  }
  if (pm === 'pnpm') {
    const ws = read(join(dir, 'pnpm-workspace.yaml'))
    if (yamlValue(ws, 'dangerouslyAllowAllBuilds') === 'true' || iniValue(read(join(dir, '.npmrc')), 'dangerously-allow-all-builds') === 'true') {
      return { id: 'install-scripts', title, status: 'fix', fact: 'dangerouslyAllowAllBuilds lets every dependency run its install scripts', fix: 'Remove dangerouslyAllowAllBuilds and list only the packages that must build: pnpm approve-builds' }
    }
    const major = declaredManager(pkg)?.name === 'pnpm' ? declaredManager(pkg)?.major ?? null : null
    if (major !== null && major < 10) {
      return { id: 'install-scripts', title, status: 'fix', fact: `pnpm ${major} runs the install scripts of every dependency`, fix: 'Move to pnpm 10 or later, which runs only the build scripts you approve (pnpm approve-builds)' }
    }
    if (major !== null) return ok(`pnpm ${major} runs only the build scripts you approved`)
    return { id: 'install-scripts', title, status: 'info', fact: 'pnpm 10 or later runs only the build scripts you approved; pnpm 9 and older run them all. The version is not pinned in package.json (packageManager)' }
  }
  if (pm === 'yarn') {
    if (yamlValue(read(join(dir, '.yarnrc.yml')), 'enableScripts') === 'false') return ok('enableScripts: false (.yarnrc.yml): dependencies cannot run code at install')
    return { id: 'install-scripts', title, status: 'fix', fact: 'Yarn runs the install scripts of every dependency, which is how most npm malware runs', fix: 'Add to .yarnrc.yml:  enableScripts: false   (allow one package with dependenciesMeta: <name>: built: true)' }
  }
  if (pm === 'yarn-classic') {
    if (iniValue(read(join(dir, '.yarnrc')), 'ignore-scripts') === 'true' || /^\s*ignore-scripts\s+true\s*$/m.test(read(join(dir, '.yarnrc')) ?? '')) return ok('ignore-scripts true (.yarnrc)')
    return { id: 'install-scripts', title, status: 'fix', fact: 'Yarn 1 runs the install scripts of every dependency, which is how most npm malware runs', fix: 'Add to .yarnrc:  ignore-scripts true' }
  }
  const trusted = Array.isArray(pkg?.trustedDependencies) ? (pkg?.trustedDependencies as unknown[]).length : 0
  return ok(trusted
    ? `Bun runs install scripts only for the ${trusted} package${trusted === 1 ? '' : 's'} in trustedDependencies`
    : 'Bun does not run the install scripts of dependencies unless you trust them (trustedDependencies)')
}

/** Shell commands in a GitHub Actions workflow, one per line of each `run:` step. */
function runCommands(text: string): string[] {
  const out: string[] = []
  const lines = text.split(/\r?\n/)
  for (let i = 0; i < lines.length; i++) {
    const m = /^(\s*)(?:-\s+)?run:\s*(.*)$/.exec(lines[i])
    if (!m) continue
    const rest = m[2].trim()
    if (rest && !/^[|>][-+]?$/.test(rest)) { out.push(rest); continue }
    // Block scalar: the indented lines that follow
    const indent = m[1].length
    for (let j = i + 1; j < lines.length; j++) {
      const l = lines[j]
      if (l.trim() === '') continue
      if (l.length - l.trimStart().length <= indent) break
      out.push(l.trim())
      i = j
    }
  }
  return out
}

function checkCi(dir: string, pm: PackageManager): CheckItem {
  const title = 'CI install'
  const wfDir = join(dir, '.github', 'workflows')
  let files: string[] = []
  try { files = readdirSync(wfDir).filter(f => /\.ya?ml$/.test(f)) } catch { /* none */ }
  if (!files.length) return { id: 'ci-install', title, status: 'info', fact: 'No GitHub Actions workflows found' }

  const loose: string[] = []
  let installs = 0
  for (const f of files) {
    for (const cmd of runCommands(read(join(wfDir, f)) ?? '')) {
      for (const part of cmd.split(/&&|\|\||;/).map(s => s.trim())) {
        // A bare `npm install` / `npm i` (flags only) resolves versions anew; `npm install -g x` installs a tool.
        if (/^npm\s+(?:install|i)(?:\s+--?[\w-]+(?:=\S+)?)*$/.test(part) && !/\s(?:-g|--global)\b/.test(part)) { loose.push(`${f}: ${part}`); installs++ }
        else if (pm === 'yarn-classic' && /^yarn(?:\s+install)?(?:\s+--?[\w-]+(?:=\S+)?)*$/.test(part) && !/--frozen-lockfile|--immutable/.test(part)) { loose.push(`${f}: ${part}`); installs++ }
        else if (/^(?:npm\s+ci|pnpm\s+(?:install|i)|yarn(?:\s+install)?|bun\s+(?:install|i))\b/.test(part)) installs++
      }
    }
  }
  if (loose.length) {
    const fix = pm === 'yarn-classic' ? 'yarn install --frozen-lockfile' : 'npm ci'
    return { id: 'ci-install', title, status: 'fix', fact: `CI can install versions the lock file does not list: ${loose.slice(0, 3).join('; ')}${loose.length > 3 ? ` and ${loose.length - 3} more` : ''}`, fix: `Use ${fix} in CI` }
  }
  if (!installs) return { id: 'ci-install', title, status: 'info', fact: `${files.length} workflow${files.length === 1 ? '' : 's'}, none installs dependencies` }
  const how = pm === 'npm' ? 'npm ci' : pm === 'pnpm' ? 'pnpm, which keeps the lock file frozen in CI' : pm === 'yarn' ? 'Yarn, which refuses lock file changes in CI' : pm === 'bun' ? 'bun install' : 'a frozen lock file'
  return { id: 'ci-install', title, status: pm === 'bun' ? 'info' : 'ok', fact: pm === 'bun' ? 'CI uses bun install; add --frozen-lockfile so it fails instead of changing the lock file' : `CI installs with ${how}` }
}

function checkAgentHook(dir: string, home: string): CheckItem {
  const title = 'AI agent installs'
  if (isHookInstalled(home, dir)) return { id: 'agent-hook', title, status: 'ok', fact: 'Claude Code checks every install with depguard before running it' }
  if (!existsSync(join(home, '.claude')) && !existsSync(join(dir, '.claude'))) {
    return { id: 'agent-hook', title, status: 'info', fact: 'Claude Code not found. Other agents can call depguard_guard through the MCP server' }
  }
  return { id: 'agent-hook', title, status: 'fix', fact: 'Claude Code runs installs without checking them first', fix: 'npx depguard-cli@latest hook install   (or the plugin: /plugin install depguard --marketplace mopanc/depguard#plugin)' }
}

/** Check a project's install settings. Reads files only: no network, no changes. */
export function checkProject(path = process.cwd(), options: CheckOptions = {}): CheckReport {
  const dir = resolve(path)
  const home = options.home ?? homedir()
  const pkg = packageJson(dir)
  const { pm, from, lock } = detectManager(dir, pkg)
  if (!pkg && !lock) {
    // Not a JavaScript project: reporting npm settings as gaps here would be noise.
    return { path: dir, packageManager: pm, detectedFrom: 'no package.json or lock file', items: [], summary: { ok: 0, fix: 0, info: 0 }, note: 'No package.json or lock file here, so there are no npm install settings to check. Point it at a JavaScript project folder.' }
  }
  const items = [
    checkLockfile(dir, lock),
    checkCooldown(dir, home, pm),
    checkInstallScripts(dir, home, pm, pkg),
    checkCi(dir, pm),
    checkAgentHook(dir, home),
  ]
  const count = (s: CheckStatus) => items.filter(i => i.status === s).length
  return { path: dir, packageManager: pm, detectedFrom: from, items, summary: { ok: count('ok'), fix: count('fix'), info: count('info') } }
}
