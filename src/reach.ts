/**
 * `depguard reach`: if a release of this package were malicious, where would it run and what
 * could it read there?
 *
 * The answer does not depend on what the package does today. A hijacked release brings its own
 * code, and in Node.js any loaded module can read the whole process.env, the user's files and
 * the network. What differs is WHERE a package runs:
 *
 *   install   its install scripts, when the project lets dependencies run them
 *   tools     build, test and lint commands, on a developer machine or in CI
 *   app       the application's Node.js process, in development and in production
 *   browser   code shipped to the users of the application
 *
 * A package with no import path found is reported as exactly that. It is never called
 * unreachable: frameworks load packages in ways static reading cannot see.
 *
 * Reads files only: no network, nothing changed, no secret value reported.
 */

import { existsSync, readFileSync, readdirSync, realpathSync, statSync } from 'node:fs'
import { builtinModules } from 'node:module'
import { homedir } from 'node:os'
import { dirname, extname, join, relative, resolve, sep } from 'node:path'
import { checkProject } from './check.js'
import { accountCredentials, readEnvSecrets } from './secrets.js'
import type { AccountCredential, EnvSecret } from './secrets.js'
import { findConfigDependencies, findScriptDependencies, normalizeToPackageName } from './sweep.js'

export type ReachContext = 'app' | 'browser' | 'tools'

export interface PackageReach {
  name: string
  version: string
  /** Where an import path was found, each with one shortest path: file or script first, package last. */
  runsIn: Array<{ context: ReachContext; path: string[] }>
}

export interface ReachReport {
  root: string
  /** Where the dependency graph was read from. */
  source: 'node_modules' | 'lockfile' | 'none'
  /** Whether a new release could run code as soon as it is installed. */
  installScripts: { run: 'yes' | 'no' | 'unknown'; fact: string }
  stats: { packages: number; app: number; browser: number; tools: number; noPathFound: number; sourceFiles: number }
  /** The package asked about: one entry per installed version. Empty when it is not installed. */
  query?: { name: string; version?: string; matches: PackageReach[] }
  /** Names and kinds only, never values. */
  secrets: EnvSecret[]
  account: AccountCredential[]
  notes: string[]
}

export interface ReachOptions {
  /** Package to ask about: `name` or `name@version`. */
  package?: string
  /** Home folder. Tests pass a temporary one. */
  home?: string
}

interface Manifest {
  name?: string
  version?: string
  dependencies?: Record<string, string>
  devDependencies?: Record<string, string>
  optionalDependencies?: Record<string, string>
  peerDependencies?: Record<string, string>
  scripts?: Record<string, string>
}

interface GraphNode { id: string; name: string; version: string; deps: string[] }

interface Graph {
  source: ReachReport['source']
  nodes: Map<string, GraphNode>
  /** The package `name` resolves to from a folder, as Node.js would find it. */
  resolve(fromDir: string, name: string): string | null
}

function readJson(path: string): Manifest | null {
  try {
    const v = JSON.parse(readFileSync(path, 'utf8')) as unknown
    return v && typeof v === 'object' ? v as Manifest : null
  } catch { return null }
}

const depNames = (m: Manifest) => [...new Set([
  ...Object.keys(m.dependencies ?? {}), ...Object.keys(m.optionalDependencies ?? {}), ...Object.keys(m.peerDependencies ?? {}),
])]

/** The installed tree: works for npm, pnpm, bun and Yarn with node_modules, symlinks included. */
function diskGraph(root: string): Graph {
  const nodes = new Map<string, GraphNode>()
  const cache = new Map<string, string | null>()

  const add = (dir: string): string | null => {
    let real: string
    try { real = realpathSync(dir) } catch { return null }
    // A workspace package linked into node_modules is the project's own code.
    if (!real.split(sep).includes('node_modules')) return null
    if (nodes.has(real)) return real
    const m = readJson(join(real, 'package.json'))
    if (!m?.name || !m.version) return null
    nodes.set(real, { id: real, name: m.name, version: m.version, deps: depNames(m) })
    return real
  }

  const list = (dir: string) => { try { return readdirSync(dir, { withFileTypes: true }) } catch { return [] } }
  const walked = new Set<string>()
  const walk = (nodeModules: string): void => {
    if (walked.has(nodeModules)) return
    walked.add(nodeModules)
    for (const e of list(nodeModules)) {
      const full = join(nodeModules, e.name)
      // pnpm (.pnpm) and bun (.bun) keep every package at <store>/<name@version>/node_modules/<name>
      if (e.name === '.pnpm' || e.name === '.bun') for (const s of list(full)) walk(join(full, s.name, 'node_modules'))
      if (e.name.startsWith('.')) continue
      for (const dir of e.name.startsWith('@') ? list(full).map(s => join(full, s.name)) : [full]) {
        const id = add(dir)
        if (id) walk(join(id, 'node_modules'))
      }
    }
  }
  walk(join(root, 'node_modules'))

  return {
    source: 'node_modules',
    nodes,
    resolve(fromDir, name) {
      const key = `${fromDir}\0${name}`
      const hit = cache.get(key)
      if (hit !== undefined) return hit
      let found: string | null = null
      for (let dir = fromDir; ; dir = dirname(dir)) {
        if (existsSync(join(dir, 'node_modules', name, 'package.json'))) { found = add(join(dir, 'node_modules', name)); break }
        if (dirname(dir) === dir) break
      }
      cache.set(key, found)
      return found
    },
  }
}

/** npm lock file v2/v3, for a project whose dependencies are not installed. */
function lockGraph(root: string): Graph | null {
  const file = ['npm-shrinkwrap.json', 'package-lock.json'].map(f => join(root, f)).find(f => existsSync(f))
  const lock = file ? readJson(file) as { packages?: Record<string, Manifest & { link?: boolean }> } | null : null
  if (!lock?.packages) return null
  const nodes = new Map<string, GraphNode>()
  for (const [key, m] of Object.entries(lock.packages)) {
    const i = key.lastIndexOf('node_modules/')
    if (i < 0 || m.link || !m.version) continue
    const id = join(root, ...key.split('/'))
    nodes.set(id, { id, name: m.name ?? key.slice(i + 'node_modules/'.length), version: m.version, deps: depNames(m) })
  }
  return {
    source: 'lockfile',
    nodes,
    resolve(fromDir, name) {
      for (let dir = fromDir; dir.length >= root.length; dir = dirname(dir)) {
        const id = join(dir, 'node_modules', ...name.split('/'))
        if (nodes.has(id)) return id
        if (dirname(dir) === dir) break
      }
      return null
    },
  }
}

const BUILTIN = new Set(builtinModules)
const isBuiltin = (s: string) => s.startsWith('node:') || BUILTIN.has(s)

export interface SourceImports {
  packages: Set<string>
  /** Imports a Node.js built-in module, so it does not run in a browser as it is. */
  usesNode: boolean
  /** Loads something whose name is only known at run time. */
  dynamic: boolean
}

/**
 * Packages a source file loads when it runs. Unlike sweep's extractImports, which asks "is it
 * mentioned?", `import type` and `declare module` do not count: they disappear before running.
 */
export function runtimeImports(source: string): SourceImports {
  const packages = new Set<string>()
  let usesNode = false
  // Whole-line comments only. Block comments are not cut with a regex: a glob such as
  // 'src/**/*.ts' looks like one and would swallow the imports after it.
  const code = source.replace(/^[ \t]*(?:\/\/|\*(?!\/)).*$/gm, '')
  const add = (spec: string) => {
    if (isBuiltin(spec)) { usesNode = true; return }
    if (/^[./#~]/.test(spec) || /^[a-z]+:/i.test(spec)) return
    packages.add(normalizeToPackageName(spec))
  }
  // At the start of a statement, so an import written inside a string is not one.
  // Found from the end, "from 'x'", and read back to the start of the statement: looking
  // for the end from every "import" takes minutes on a file built to have many of them.
  for (const m of code.matchAll(/\bfrom\s*['"]([^'"\n]+)['"]/g)) {
    let start = m.index
    while (start > 0 && !'\'"`;()'.includes(code[start - 1])) start--
    const statement = code.slice(Math.max(0, start - 1), m.index)
    const head = /(?:^|(?<=[;}>]))[ \t]*(?:import|export)\b/m.exec(statement)
    if (!head || /^\s*type\s+[^\s,]/.test(statement.slice(head.index + head[0].length))) continue
    add(m[1])
  }
  for (const m of code.matchAll(/(?:^|[;}>])[ \t]*import\s*['"]([^'"\n]+)['"]/gm)) add(m[1])
  for (const m of code.matchAll(/\b(?:import|require|require\.resolve)\s*\(\s*(?:\/\*[^*]*\*\/\s*)*['"`]([^'"`\n$]+)['"`]/g)) add(m[1])
  const dynamic = /\b(?:import|require)\s*\(\s*(?:[A-Za-z_$]|`[^`]*\$\{)/.test(code)
  return { packages, usesNode, dynamic }
}

const SOURCE_EXT = new Set(['.js', '.cjs', '.mjs', '.jsx', '.ts', '.cts', '.mts', '.tsx', '.vue', '.svelte', '.astro'])
const SKIP_DIRS = new Set([
  'node_modules', 'dist', 'build', 'out', 'coverage', 'vendor', 'venv', '__pycache__', 'bower_components', 'target',
])
const MAX_FILES = 20_000
const MAX_FILE_BYTES = 2_000_000

/** Source files and the folders that hold a package.json, never following symlinks. */
function collect(root: string): { files: string[]; units: string[]; truncated: boolean } {
  const files: string[] = []
  const units = [root]
  let truncated = false
  const walk = (dir: string, depth: number): void => {
    let entries
    try { entries = readdirSync(dir, { withFileTypes: true }) } catch { return }
    if (depth > 0 && entries.some(e => e.name === 'package.json' && e.isFile())) units.push(dir)
    for (const e of entries) {
      if (e.isFile() && SOURCE_EXT.has(extname(e.name)) && !e.name.endsWith('.d.ts')) {
        if (files.length >= MAX_FILES) { truncated = true; return }
        files.push(join(dir, e.name))
      } else if (e.isDirectory() && depth < 20 && !SKIP_DIRS.has(e.name) && (!e.name.startsWith('.') || e.name === '.storybook')) {
        walk(join(dir, e.name), depth + 1)
      }
    }
  }
  walk(root, 0)
  return { files, units, truncated }
}

const RENDERS_BOTH = ['next', 'nuxt', 'astro', 'gatsby', '@sveltejs/kit', '@remix-run/react', '@react-router/dev', '@angular/ssr', '@tanstack/react-start', '@adonisjs/inertia', '@builder.io/qwik-city']
const UI = ['react-dom', 'react-native', 'vue', 'svelte', 'preact', 'solid-js', 'lit', 'jquery', '@angular/platform-browser', '@builder.io/qwik']
const SERVER = ['express', 'fastify', 'koa', 'hono', '@nestjs/core', '@hapi/hapi', '@adonisjs/core', '@trpc/server', '@apollo/server', '@prisma/client', 'pg', 'mysql2', 'mongoose', 'mongodb']

/** Loaded by a rendering framework on both sides, whether or not a file imports them. */
const RUNTIMES = ['react', 'react-dom', 'vue', 'svelte']

type UnitKind = 'node' | 'ui' | 'both' | 'mixed'

function unitKind(dir: string): UnitKind {
  const m = readJson(join(dir, 'package.json')) ?? {}
  const has = (names: string[]) => names.some(n => m.dependencies?.[n] ?? m.devDependencies?.[n] ?? m.peerDependencies?.[n])
  if (has(RENDERS_BOTH)) return 'both'
  const ui = has(UI) || existsSync(join(dir, 'index.html'))
  return ui ? (has(SERVER) ? 'mixed' : 'ui') : 'node'
}

const TOOL_FILE = /(^|\/)(tests?|__tests__|__mocks__|e2e|cypress|fixtures|benchmarks?|\.storybook)\/|^(scripts|tools)\/|\.(test|spec|e2e|e2e-spec|stories|bench)\.[^/]+$|(^|\/)[^/]+\.config\.[^/]+$|(^|\/)\.[^/]+$|(^|\/)(gulpfile|gruntfile)\.[^/]+$/i
const SERVER_FILE = /(^|\/)(server|api|backend)\/|(^|\/)(route|middleware|instrumentation)\.[jt]s$|\.server\.[^/]+$/i
const CLIENT_FILE = /(^|\/)(client|frontend|web|ui|components|public)\//i

/** Where a source file runs. When the file does not say, every place it could run. */
export function fileContexts(path: string, kind: UnitKind, usesNode: boolean): ReachContext[] {
  if (TOOL_FILE.test(path)) return ['tools']
  if (kind === 'node') return ['app']
  if (kind === 'ui') return usesNode ? ['app'] : ['browser']
  if (SERVER_FILE.test(path) || usesNode) return ['app']
  if (kind === 'mixed' && CLIENT_FILE.test(path)) return ['browser']
  return ['app', 'browser']
}

/** Shortest path from the project's own files to every package they lead to. */
function spread(graph: Graph, seeds: Map<string, string>): Map<string, string[]> {
  const paths = new Map<string, string[]>()
  const queue: string[] = []
  for (const [id, from] of seeds) { paths.set(id, [from, graph.nodes.get(id)?.name ?? id]); queue.push(id) }
  for (let i = 0; i < queue.length; i++) {
    const node = graph.nodes.get(queue[i])
    const path = paths.get(queue[i])
    if (!node || !path) continue
    for (const dep of node.deps) {
      const id = graph.resolve(node.id, dep)
      if (!id || paths.has(id)) continue
      paths.set(id, [...path, graph.nodes.get(id)?.name ?? dep])
      queue.push(id)
    }
  }
  return paths
}

function installScripts(root: string, home: string): ReachReport['installScripts'] {
  const item = checkProject(root, { home }).items.find(i => i.id === 'install-scripts')
  if (!item) return { run: 'unknown', fact: 'the package manager could not be told' }
  return { run: item.status === 'ok' ? 'no' : item.status === 'fix' ? 'yes' : 'unknown', fact: item.fact }
}

function splitSpec(spec: string): { name: string; version?: string } {
  const at = spec.lastIndexOf('@')
  return at > 0 ? { name: spec.slice(0, at), version: spec.slice(at + 1) } : { name: spec }
}

/** `reach`, `reach chalk`, `reach ./app`, `reach chalk ./app`: a path starts with . / ~ or is an existing folder with a package.json. */
export function splitReachArgs(args: string[]): { package?: string; path?: string } {
  if (args.length >= 2) return { package: args[0], path: args[1] }
  const [only] = args
  if (only === undefined) return {}
  const isPath = /^(\.|\/|~|[A-Za-z]:[\\/])/.test(only) || existsSync(join(only, 'package.json'))
  return isPath ? { path: only } : { package: only }
}

/** Analyse one project. Reads files only. */
export function analyzeReach(path = process.cwd(), options: ReachOptions = {}): ReachReport {
  let root = resolve(path)
  try { root = realpathSync(root) } catch { /* reported as empty below */ }
  const home = options.home ?? homedir()
  const notes: string[] = []

  const installed = existsSync(join(root, 'node_modules')) ? diskGraph(root) : null
  const graph: Graph = (installed && installed.nodes.size > 0 ? installed : null) ?? lockGraph(root)
    ?? { ...diskGraph(root), source: 'none' }

  const { files, units, truncated } = collect(root)
  if (truncated) notes.push(`Only the first ${MAX_FILES.toLocaleString('en-US')} source files were read.`)

  const kinds = new Map(units.map(u => [u, unitKind(u)]))
  const unitOf = (file: string): string => {
    for (let dir = dirname(file); dir.length >= root.length; dir = dirname(dir)) if (kinds.has(dir)) return dir
    return root
  }

  const seeds: Record<ReachContext, Map<string, string>> = { app: new Map(), browser: new Map(), tools: new Map() }
  const seed = (context: ReachContext, fromDir: string, name: string, label: string) => {
    const id = graph.resolve(fromDir, name)
    if (id && !seeds[context].has(id)) seeds[context].set(id, label)
  }

  let dynamicFiles = 0
  for (const file of files) {
    let source: string
    try {
      if (statSync(file).size > MAX_FILE_BYTES) continue
      source = readFileSync(file, 'utf8')
    } catch { continue }
    const imports = runtimeImports(source)
    const unit = unitOf(file)
    const inUnit = relative(unit, file).split(sep).join('/')
    const contexts = fileContexts(inUnit, kinds.get(unit) ?? 'node', imports.usesNode)
    if (imports.dynamic && !contexts.includes('tools')) dynamicFiles++
    const label = relative(root, file).split(sep).join('/')
    for (const name of imports.packages) for (const c of contexts) seed(c, dirname(file), name, label)
  }
  for (const unit of units) {
    const manifest = relative(root, join(unit, 'package.json')).split(sep).join('/')
    const scripts = readJson(join(unit, 'package.json'))?.scripts ?? {}
    // `next start` serves the application: that command is the app, not a tool.
    const starts = Object.fromEntries(Object.entries(scripts).filter(([name]) => /^(start|serve)(:|$)/.test(name)))
    // Binaries can be hoisted to the root of a workspace.
    for (const at of new Set([unit, root])) {
      for (const name of findScriptDependencies(scripts, at).keys()) seed('tools', at, name, `${manifest} scripts`)
      for (const name of findScriptDependencies(starts, at).keys()) seed('app', at, name, `${manifest} scripts`)
    }
    // A rendering framework runs the project's files, so no file has to import it.
    if (kinds.get(unit) === 'both') {
      for (const name of [...RENDERS_BOTH, ...RUNTIMES]) for (const c of ['app', 'browser'] as const) seed(c, unit, name, manifest)
    }
    for (const name of findConfigDependencies(unit).keys()) seed('tools', unit, name, 'tool config')
  }
  if (dynamicFiles > 0) notes.push(`${dynamicFiles} source file${dynamicFiles === 1 ? ' loads' : 's load'} modules by a name only known at run time, so some paths cannot be seen.`)
  if (graph.source === 'none') notes.push('Dependencies are not installed and there is no npm lock file to read them from, so there are no paths to show. Install them and run this again.')

  const reached: Record<ReachContext, Map<string, string[]>> = {
    app: spread(graph, seeds.app), browser: spread(graph, seeds.browser), tools: spread(graph, seeds.tools),
  }
  const contexts: ReachContext[] = ['app', 'browser', 'tools']
  const describe = (n: GraphNode): PackageReach => ({
    name: n.name,
    version: n.version,
    runsIn: contexts.flatMap(context => {
      const p = reached[context].get(n.id)
      return p ? [{ context, path: p }] : []
    }),
  })

  const report: ReachReport = {
    root,
    source: graph.source,
    installScripts: installScripts(root, home),
    stats: {
      packages: graph.nodes.size,
      app: reached.app.size,
      browser: reached.browser.size,
      tools: reached.tools.size,
      noPathFound: [...graph.nodes.keys()].filter(id => contexts.every(c => !reached[c].has(id))).length,
      sourceFiles: files.length,
    },
    secrets: readEnvSecrets(root, units),
    account: accountCredentials(home),
    notes,
  }
  if (options.package) {
    const { name, version } = splitSpec(options.package)
    const matches: PackageReach[] = []
    // Several copies of one version count once, with every place any of them runs.
    for (const node of graph.nodes.values()) {
      if (node.name !== name || (version && node.version !== version)) continue
      const next = describe(node)
      const same = matches.find(m => m.version === next.version)
      if (!same) { matches.push(next); continue }
      for (const r of next.runsIn) if (!same.runsIn.some(x => x.context === r.context)) same.runsIn.push(r)
    }
    report.query = { name, ...(version ? { version } : {}), matches }
  }
  return report
}
