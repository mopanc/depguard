/**
 * What else an install would bring. event-stream was clean code: the malware was in
 * flatmap-stream, a package it started to depend on. Checking only the name that was
 * asked for misses that.
 *
 * npm itself works out the tree, in an empty temporary folder, so the answer is what npm
 * would install. It writes a lock file and nothing else: no package is downloaded.
 *
 * This runs before anyone approved the install, so it must not run code from a package:
 * install scripts are off, and git is replaced by a program that does not exist. For a git
 * dependency npm would otherwise start git and download the repository. In tests with npm
 * 10.9 its scripts did not run with these flags; git is off so as not to depend on that.
 */
import { execFile } from 'node:child_process'
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { getCompromisedIncidents } from './advisory-db.js'
import { getDependencyParents, readLockfilePackages } from './lockfile.js'

export interface TreeMalware {
  name: string
  version: string
  description: string
  /** The packages asked for that bring it. Empty when it could not be told. */
  broughtBy: string[]
}
export interface TreeCheck {
  /** false: the tree could not be worked out, so the dependencies were not checked. */
  checked: boolean
  /** How many packages the install would bring, the ones asked for included. */
  packages: number
  malware: TreeMalware[]
}
export type TreeChecker = (specs: string[]) => Promise<TreeCheck>

const NOT_CHECKED: TreeCheck = { checked: false, packages: 0, malware: [] }

/** Only name, name@version, name@range and name@tag. Never a URL, a folder, an alias or a flag. */
const REGISTRY_SPEC = /^(?:@[a-z0-9~][\w.~-]*\/)?[a-z0-9~_][\w.~-]*(?:@[\w.^~<>=|*+ -]+)?$/i

export const isTreeSpec = (spec: string): boolean => REGISTRY_SPEC.test(spec)

function npmCommand(): [string, string[]] {
  if (process.platform !== 'win32') return ['npm', []]
  // npm is a .cmd file on Windows, which needs a shell. Its JavaScript does not.
  return [process.execPath, [join(dirname(process.execPath), 'node_modules', 'npm', 'bin', 'npm-cli.js')]]
}

export async function checkTree(specs: string[], options: { timeoutMs?: number; env?: NodeJS.ProcessEnv } = {}): Promise<TreeCheck> {
  if (!specs.length || !specs.every(isTreeSpec)) return NOT_CHECKED
  let dir: string | undefined
  try {
    dir = mkdtempSync(join(tmpdir(), 'depguard-tree-'))
    writeFileSync(join(dir, 'package.json'), '{"private":true}')
    const [command, first] = npmCommand()
    const args = [...first, 'install', '--package-lock-only', '--ignore-scripts', `--git=${join(dir, 'no-git')}`,
      '--package-lock=true', '--dry-run=false', '--global=false', '--workspaces=false', `--prefix=${dir}`,
      // Conflicting peer dependencies stop npm, and not every package manager
      '--force', '--no-audit', '--no-fund', '--loglevel=silent', '--', ...specs]
    const cwd = dir
    await new Promise<void>((resolve, reject) => {
      execFile(command, args, { cwd, env: options.env ?? process.env, timeout: options.timeoutMs ?? 30_000, windowsHide: true }, err => err ? reject(err) : resolve())
    })
    const lock = join(dir, 'package-lock.json')
    const packages = existsSync(lock) ? readLockfilePackages(lock) : null
    if (!packages?.length) return NOT_CHECKED
    const parents = getDependencyParents(dir)
    const malware = new Map<string, TreeMalware>()
    for (const { name, version } of packages) {
      const incident = getCompromisedIncidents(name, version)[0]
      if (incident) malware.set(`${name}@${version}`, { name, version, description: incident.description.replace(/\.+$/, ''), broughtBy: [...parents.get(name) ?? []].filter(p => p !== name) })
    }
    return { checked: true, packages: packages.length, malware: [...malware.values()] }
  } catch {
    return NOT_CHECKED
  } finally {
    if (dir) rmSync(dir, { recursive: true, force: true })
  }
}

export function describeTreeMalware(m: TreeMalware): string {
  return `${m.broughtBy.length ? `${m.broughtBy.join(', ')} brings` : 'the install brings'} ${m.name}@${m.version}, a known malicious version: ${m.description}`
}
