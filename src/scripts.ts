/**
 * The commands a shell line would run, with the scripts it starts opened: `bash setup.sh`,
 * `./setup.sh`, `source env.sh`, `npm run build`, `make deploy`. An install in there is an
 * install, whoever typed the line.
 *
 * Files are only read, never run.
 */
import { closeSync, constants, existsSync, fstatSync, openSync, readFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { ASSIGNMENT, shellSteps } from './shell.js'

export interface RunCommand {
  words: string[]
  /** Folder it runs in. null when the line does not say. */
  dir: string | null
  /** The file it was read from, when it was not in the line itself. */
  file?: string
  /** From package.json or a Makefile: commands a project runs every day. */
  project?: boolean
  /** Variables the line itself sets for it, in front or with `export`. Never those set inside a file. */
  env?: string[]
}
/** Reduces `npm --silent run x` to `npm run x`; null when it is not a package manager. */
type Manager = (words: string[]) => string[] | null

const MAX_BYTES = 512 * 1024
const MAX_FILES = 40
const RUN_VERBS = new Set(['run', 'run-script', 'rum', 'urn'])
/** `npm test` runs the script called test. */
const OWN_VERBS: Record<string, string> = { test: 'test', t: 'test', tst: 'test', start: 'start', stop: 'stop', restart: 'restart' }
const INSTALL_VERBS = new Set(['install', 'i', 'ci', 'clean-install'])
export const FOLDER_FLAG = /^(?:--prefix|--cwd|--dir|-C)(?:=(.+))?$/

/** A text file, or null: not there, too big, binary, or not a plain file. */
function readText(path: string): string | null {
  let fd: number | undefined
  try {
    // Without O_NONBLOCK, opening a pipe waits for somebody to write to it
    fd = openSync(path, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0))
    const info = fstatSync(fd)
    if (!info.isFile() || info.size > MAX_BYTES) return null
    const text = readFileSync(fd, 'utf8')
    return text.includes('\0') ? null : text
  } catch {
    return null
  } finally {
    if (fd !== undefined) closeSync(fd)
  }
}

export function folderOf(words: string[], dir: string, home: string): string | null {
  const at = words.findIndex(w => FOLDER_FLAG.test(w))
  const folder = at < 0 ? undefined : FOLDER_FLAG.exec(words[at])?.[1] ?? words[at + 1]
  return folder ? moveTo(dir, folder, home) : dir
}

function moveTo(from: string, to: string, home: string): string | null {
  return /[$`*]/.test(to) ? null : resolve(from, to.replace(/^~(?=\/|$)/, home))
}

/** The commands of package.json scripts that `npm run x`, `npm test` or `npm install` would run. */
function packageScripts(managed: string[], words: string[], dir: string): { file: string; dir: string; names: string[]; scripts: Record<string, unknown> } | null {
  const [tool, verb = 'install', ...rest] = managed
  let here = dir
  while (!existsSync(join(here, 'package.json'))) {
    const up = dirname(here)
    if (up === here) return null
    here = up
  }
  const file = join(here, 'package.json')
  let scripts: unknown
  try { scripts = (JSON.parse(readText(file) ?? '{}') as { scripts?: unknown }).scripts } catch { return null }
  if (!scripts || typeof scripts !== 'object') return null
  const own = scripts as Record<string, unknown>
  let names: string[] = []
  if (INSTALL_VERBS.has(verb)) {
    // The project's own scripts run when the project is installed, not when a package is added globally
    if (!words.some(w => w === '--ignore-scripts' || w === '-g' || w === '--global')) names = ['preinstall', 'install', 'postinstall', 'prepublish', 'preprepare', 'prepare', 'postprepare']
  } else {
    const name = RUN_VERBS.has(verb) ? rest.find(w => !w.startsWith('-')) : OWN_VERBS[verb] ?? (tool === 'npm' ? undefined : verb)
    if (name !== undefined && Object.hasOwn(own, name)) names = [`pre${name}`, name, `post${name}`]
  }
  return names.length ? { file, dir: here, names, scripts: own } : null
}

/** The recipe lines `make <targets>` would run, prerequisites included. */
export function makeCommands(text: string, wanted: string[]): string {
  const rules = new Map<string, { needs: string[]; lines: string[] }>()
  const vars = new Map<string, string>()
  let current: string[] = []
  let first: string | undefined
  for (const line of text.replace(/\\\n/g, ' ').split('\n')) {
    if (line.startsWith('\t')) { for (const t of current) rules.get(t)?.lines.push(line.replace(/^[\s@+-]+/, '')); continue }
    const set = /^(?:export\s+)?([\w.-]+)\s*(?:\?|::?|\+)?=\s*(.*)$/.exec(line)
    if (set) { vars.set(set[1], set[2]); current = []; continue }
    const rule = /^([^\s#:=][^:=#]*?)\s*::?(?!=)([^=]*)$/.exec(line)
    if (!rule) { if (line.trim() && !line.startsWith('#')) current = []; continue }
    const [needs, inline] = rule[2].split(';')
    current = rule[1].split(/\s+/)
    for (const t of current) {
      const known = rules.get(t) ?? { needs: [], lines: [] }
      known.needs.push(...needs.replace(/#.*/, '').split(/[\s|]+/).filter(Boolean))
      if (inline) known.lines.push(inline.trim())
      rules.set(t, known)
      if (!t.startsWith('.')) first ??= t
    }
  }
  const out: string[] = []
  const done = new Set<string>()
  const visit = (target: string) => {
    const rule = rules.get(target)
    if (!rule || done.has(target)) return
    done.add(target)
    rule.needs.forEach(visit)
    out.push(...rule.lines)
  }
  for (const target of wanted.length ? wanted : first ? [first] : []) visit(target)
  const fill = (s: string) => s.replace(/\$[({]([\w.-]+)[)}]/g, (all, name: string) => name === 'MAKE' ? 'make' : vars.get(name) ?? all)
  // Each line runs in a shell of its own
  return out.map(line => `(${fill(fill(line)).replace(/\$\$/g, '$')}\n)`).join('\n')
}

export function commandsRun(command: string, cwd: string, manager: Manager, home = homedir()): RunCommand[] {
  const out: RunCommand[] = []
  const opened = new Set<string>()

  /** Returns the folder the shell ends in, for a script that is sourced. */
  const walk = (line: string, start: string | null, from: Pick<RunCommand, 'file' | 'project' | 'env'>): string | null => {
    let dir = start
    let exported = from.env ?? []
    const outer: Array<{ dir: string | null; exported: string[] }> = []
    const open = (key: string): boolean => {
      if (opened.has(key) || opened.size >= MAX_FILES) return false
      opened.add(key)
      return true
    }
    for (const step of shellSteps(line)) {
      if (step === 'enter') { outer.push({ dir, exported }); continue }
      if (step === 'leave') { const back = outer.pop(); if (back) ({ dir, exported } = back); continue }
      const { words } = step
      if (!words.length) continue
      if (words[0] === 'export' && !from.file) exported = [...exported, ...words.slice(1).filter(w => ASSIGNMENT.test(w))]
      const env = from.file ? exported : [...exported, ...step.env ?? []]
      const origin = env.length ? { ...from, env } : from
      if (step.elsewhere) { out.push({ words, dir: null, ...origin }); continue }
      if (words[0] === 'cd') {
        const to = words.slice(1).find(w => w === '-' || !w.startsWith('-')) ?? home
        // `cd "$(dirname "$0")"`, the usual first line of a script
        const own = from.file && !from.project ? /^\$\(\)(\/.*)?$/.exec(to) : null
        dir = own ? resolve(dirname(from.file as string), `.${own[1] ?? ''}`) : dir === null && !/^[/~]/.test(to) || to === '-' ? null : moveTo(dir ?? '/', to, home)
        continue
      }
      out.push({ words, dir, ...origin })
      if (!dir) continue

      if (step.script !== undefined) {
        const file = moveTo(dir, step.script, home)
        const text = file && open(file) ? readText(file) : null
        if (!file || text === null) continue
        // `./tool` can be a Node.js or Python program
        if (step.direct && /^#!/.test(text) && !/^#!.*\b(?:ba|z|da|k|a|fi)?sh\b/.test(text)) continue
        const end = walk(text, dir, { file, project: from.project, env })
        if (step.sourced) dir = end
        continue
      }
      if (/^(?:.*\/)?g?make$/.test(words[0])) {
        const value = (flag: string) => { const i = words.indexOf(flag); return i < 0 ? undefined : words[i + 1] }
        const folder = moveTo(dir, value('-C') ?? '.', home)
        const named = value('-f')
        if (!folder) continue
        const wanted = words.slice(1).filter((w, i, all) => !w.startsWith('-') && !w.includes('=') && !['-C', '-f', '-j'].includes(all[i - 1]))
        for (const name of named ? [named] : ['GNUmakefile', 'makefile', 'Makefile']) {
          const file = resolve(folder, name)
          const text = readText(file)
          if (text === null) continue
          if (open(`${file} ${wanted.join(' ')}`)) walk(makeCommands(text, wanted), folder, { file, project: true, env })
          break
        }
        continue
      }
      const managed = manager(words)
      const folder = managed && folderOf(words, dir, home)
      const found = managed && folder ? packageScripts(managed, words, folder) : null
      for (const name of found?.names ?? []) {
        const body = found?.scripts[name]
        if (found && typeof body === 'string' && open(`${found.file} ${name}`)) walk(body, found.dir, { file: found.file, project: true, env })
      }
    }
    return dir
  }
  walk(command, cwd, {})
  return out
}
