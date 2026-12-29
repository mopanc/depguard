#!/usr/bin/env node

import { parseArgs } from 'node:util'
import { DEPGUARD_VERSION } from './version.js'
import { audit } from './audit.js'
import { search } from './search.js'
import { score } from './scorer.js'
import { shouldUse } from './advisor.js'
import { guardInstall, guardIncomplete } from './guard.js'
import { parseMinAge } from './release-age.js'
import { sweep } from './sweep.js'
import { auditTransitive } from './transitive.js'
import { review } from './review.js'
import { generateSBOM } from './sbom.js'
import { remediate } from './remediate.js'
import { auditWorkspace } from './workspace-audit.js'
import { checkProject } from './check.js'
import type { CheckReport } from './check.js'
import { scanExposure } from './exposure.js'
import { analyzeReach, splitReachArgs } from './reach.js'
import { formatReach } from './reach-text.js'
import type { ExposureReport, ExposureLocation } from './exposure.js'
import { auditMcpServers, tildify } from './mcp-audit.js'
import { runHook, installHook, uninstallHook, settingsPath, AGENTS, AGENT_NAMES } from './hook.js'
import type { Agent } from './hook.js'
import { runStart } from './start.js'
import type { McpAuditReport, McpSeverity } from './mcp-audit.js'
import type { AutoExecFinding, AutoExecSeverity, WorkspaceAuditResult } from './workspace-audit.js'
import { auditProject } from './bulk.js'
import { auditToSarif, auditProjectToSarif, workspaceToSarif } from './sarif.js'
import type { SarifLog } from './sarif.js'
import { loadStats, recordCall } from './stats.js'
import { initAdvisoryUpdates, isDatabaseLoaded } from './advisory-db.js'
import { existsSync, writeFileSync } from 'node:fs'

// On macOS a pipe is written later, and process.exit() does not wait: `--json | jq` got the
// first 64 KB. Blocking writes, as Linux already does, deliver all of it.
for (const stream of [process.stdout, process.stderr]) {
  (stream as unknown as { _handle?: { setBlocking?: (on: boolean) => void } })._handle?.setBlocking?.(true)
}

const { values, positionals } = parseArgs({
  allowPositionals: true,
  options: {
    'target-license': { type: 'string', default: 'MIT' },
    'threshold': { type: 'string' },
    'limit': { type: 'string', default: '10' },
    'json': { type: 'boolean', default: false },
    'format': { type: 'string' },
    'mcp': { type: 'boolean', default: false },
    'all-tools': { type: 'boolean', default: false },
    'block': { type: 'boolean', default: false },
    'min-age': { type: 'string' },
    'include-dev': { type: 'boolean', default: false },
    'omit-dev': { type: 'boolean', default: false },
    'full': { type: 'boolean', default: false },
    'include-vex': { type: 'boolean', default: false },
    'skip-global': { type: 'boolean', default: false },
    'skip-cache': { type: 'boolean', default: false },
    'max-depth': { type: 'string' },
    'offline': { type: 'boolean', default: false },
    'project': { type: 'boolean', default: false },
    'agent': { type: 'string' },
    'output': { type: 'string', short: 'o' },
    'help': { type: 'boolean', short: 'h', default: false },
    'version': { type: 'boolean', short: 'v', default: false },
  },
})

if (values.version) {
  console.log(DEPGUARD_VERSION)
  process.exit(0)
}

// Launch MCP server when --mcp flag is passed
if (values.mcp) {
  void import('./mcp.js')
} else {

const command = positionals[0]

const HELP_MAIN = `
depguard: is this machine safe from npm malware, and is your AI agent?

Start here:
  depguard-cli                 Check this machine and protect your AI agent (asks before changing anything)

Main commands:
  exposure [paths...]          Was this machine hit by a known npm attack?
  mcp                          Are the MCP servers your AI tools start safe?
  guard <package[@version]>    Check a package before installing it
  audit-workspace [path]       Check a cloned repo before opening it in an IDE
  check [path]                 Is this project set up to resist a supply-chain attack?
  reach [package] [path]       If a package were hijacked, where would it run and what could it read?

More commands: depguard-cli help all
Docs: https://depguard.dev/docs
`

const HELP_ALL = `
depguard-cli <command> [options]

Check
  (no command)                 Check this machine and offer protection
  exposure [paths...]          Known-malicious versions in projects, global installs and download caches
                               --skip-global  --skip-cache  --max-depth <n> (default 8)
  mcp [project paths...]       MCP servers of Claude Code, Claude Desktop, Cursor, VS Code, Windsurf, Gemini
                               --offline (config checks only)
  audit-workspace [path]       What a repo runs by itself, in editors and AI agents
  check [path]                 Project install settings: lock file, wait for new releases,
                               install scripts, CI install, AI agent hook
  reach [package] [path]       Where a hijacked release would run (install, tools, app, browser) and
                               the secrets there, by name only

Protect
  guard <package[@version]>    allow / warn / block before installing   --threshold <n>  --block
                               --min-age <24h|3d|0> wait for new releases (default 24h)
  hook install|uninstall       Claude Code checks every install before it runs   --project
                               Same for Codex and Gemini CLI                    --agent codex|gemini
  --mcp                        Start the MCP server (6 tools listed; --all-tools lists 17)

Audit
  audit <package[@version]>    One package: malware scan, vulnerabilities, install scripts, license
  audit-project <package.json> Every dependency, transitives from the lock file   --omit-dev
  audit-deep <package>         The full transitive tree of one package
  remediate <package.json>     Which direct dependencies to bump
  sbom <package.json>          CycloneDX 1.6 SBOM   --include-vex  --include-dev  -o <file>

Find and clean
  should-use <intent...>       Built-in, package or write it yourself?
  search <keywords...>         npm search ranked by score   --limit <n>
  score <package>              Quality score 0-100
  sweep [path]                 Unused dependencies   --include-dev
  review [path]                Leftovers from AI coding sessions   --full
  stats                        Local usage statistics (never sent anywhere)

Common options
  --json                       JSON output
  --format sarif               SARIF 2.1.0 (audit, audit-project, audit-workspace)
  --target-license <id>        Your project's license (default MIT)
  -h, --help    -v, --version

Exit codes
  0  finished (audit and guard also report warnings with 0: read the output)
  1, 2  something was found, blocked or missing, or the command was used wrongly
  3  incomplete: something could not be checked, so it is not a clean result
`

if (values.help || command === 'help') {
  console.log(positionals[1] === 'all' ? HELP_ALL : HELP_MAIN)
  process.exit(0)
}

function output(data: unknown, json: boolean): void {
  if (json) {
    console.log(JSON.stringify(data, null, 2))
  } else if (typeof data === 'object' && data !== null) {
    printFormatted(data as Record<string, unknown>)
  }
}

function printFormatted(obj: Record<string, unknown>, indent = 0): void {
  const pad = '  '.repeat(indent)
  for (const [key, val] of Object.entries(obj)) {
    // Skip undefined and null values
    if (val === undefined || val === null) continue
    if (Array.isArray(val)) {
      if (val.length === 0) {
        console.log(`${pad}${key}: (none)`)
      } else if (typeof val[0] === 'object') {
        console.log(`${pad}${key}:`)
        for (const item of val) {
          printFormatted(item as Record<string, unknown>, indent + 1)
          console.log()
        }
      } else {
        console.log(`${pad}${key}: ${val.join(', ')}`)
      }
    } else if (typeof val === 'object' && val !== null) {
      console.log(`${pad}${key}:`)
      printFormatted(val as Record<string, unknown>, indent + 1)
    } else {
      console.log(`${pad}${key}: ${val}`)
    }
  }
}

function severityTag(s: AutoExecSeverity): string {
  return s === 'HIGH' ? '[HIGH]' : s === 'WARN' ? '[WARN]' : '[INFO]'
}

function printCheck(r: CheckReport): void {
  console.log('')
  console.log(`depguard check: ${r.path}`)
  if (r.note) {
    console.log(`  ${r.note}`)
    console.log('')
    return
  }
  console.log(`  Package manager: ${r.packageManager} (${r.detectedFrom})`)
  console.log('')
  const tag = { ok: 'OK  ', fix: 'FIX ', info: 'INFO' } as const
  for (const item of r.items) {
    console.log(`  ${tag[item.status]}  ${item.title}`)
    console.log(`        ${item.fact}`)
    if (item.fix) console.log(`        Fix: ${item.fix}`)
  }
  console.log('')
  console.log(r.summary.fix === 0
    ? `  Nothing to fix: ${r.summary.ok} of ${r.items.length} in place.`
    : `  ${r.summary.fix} to fix, ${r.summary.ok} in place. Each fix is one line, and depguard changed nothing.`)
  console.log('')
}

function printWorkspaceAudit(result: WorkspaceAuditResult): void {
  console.log('')
  console.log(`Workspace auto-exec surface audit — ${result.scannedPath}`)
  console.log(`  Surfaces checked: ${result.surfacesChecked.length}${result.surfacesChecked.length > 0 ? ` (${result.surfacesChecked.join(', ')})` : ''}`)
  console.log('')

  if (result.unread) {
    console.log('  INCOMPLETE  These files could not be read, so they were not checked. Open them in a plain text editor before you open the repo:')
    for (const file of result.unread) console.log(`    - ${file}`)
    console.log('')
  }

  if (result.findings.length === 0) {
    if (result.unread) {
      // Said above: nothing here may read as clean.
    } else if (result.surfacesChecked.length === 0) {
      console.log('  No auto-execution surfaces present in this repo.')
    } else {
      console.log('  Nothing found that runs by itself, and no hidden text. Instructions you can read are not judged: read them.')
    }
    console.log('')
    console.log(`  Note: ${result.note}`)
    console.log('')
    return
  }

  for (const f of result.findings as AutoExecFinding[]) {
    console.log(`  ${severityTag(f.severity)} ${f.source} — ${f.file}`)
    console.log(`         Trigger: ${f.trigger}`)
    console.log(`         Command: ${f.command}`)
    for (const reason of f.reasons) {
      console.log(`         - ${reason}`)
    }
    console.log('')
  }

  const { high, warn, info } = result.summary
  console.log(`  Summary: ${high} HIGH, ${warn} WARN, ${info} INFO  (${result.findings.length} findings across ${result.surfacesChecked.length} surfaces)`)
  console.log('')
  console.log(`  Note: ${result.note}`)
  console.log('')
}

function describeLocation(l: ExposureLocation): string {
  if (l.kind === 'npm-cache') {
    return `npm cache    tarball downloaded${l.downloadedAt ? ` on ${l.downloadedAt.slice(0, 10)}` : ''}`
  }
  if (l.kind === 'global') return `global       ${l.path}`
  if (l.kind === 'installed') return `installed    ${l.path}`
  if (l.kind !== 'lockfile') return `${l.kind.replace('-', ' ').padEnd(12)} ${l.path}`
  const notes: string[] = []
  if (l.onDisk === true) notes.push('installed on disk')
  if (l.onDisk === false) notes.push('in lock file, not on disk')
  if (l.hasInstallScript) notes.push('runs install scripts')
  return `lock file    ${l.path}${l.installPath ? ` (${l.installPath})` : ''}${notes.length ? `  [${notes.join(', ')}]` : ''}`
}

function printMcpAudit(r: McpAuditReport): void {
  const tty = process.stdout.isTTY && !process.env.NO_COLOR
  const paint = (code: string, t: string) => (tty ? `\x1b[${code}m${t}\x1b[0m` : t)
  const label: Record<McpSeverity, string> = { high: paint('1;31', 'HIGH  '), medium: paint('1;33', 'MEDIUM'), info: paint('2', 'INFO  ') }

  console.log('depguard mcp audit')
  const incomplete = () => {
    console.log(`  ${paint('1;33', 'INCOMPLETE')}  This is not a clean result:`)
    for (const reason of r.incomplete ?? []) console.log(`    - ${reason}`)
  }
  if (r.servers.length === 0 && r.incomplete) {
    incomplete()
    console.log('')
    return
  }
  if (r.servers.length === 0) {
    console.log('  No MCP servers configured for Claude Code, Claude Desktop, Cursor, VS Code, Windsurf or Gemini CLI were found.')
    console.log('  Project configs (.mcp.json, .cursor/mcp.json, .vscode/mcp.json) are read from the current folder: run it inside a project, or pass project folders.')
    console.log('')
    return
  }
  console.log(`  Configs:  ${r.configsFound.map(p => tildify(p)).join(', ')}`)
  console.log('')
  for (const s of r.servers) {
    const what = s.package ? `npm ${s.package.name}${s.package.pinned ? '@' + s.package.requested : ''}` : s.url ? s.url.replace(/\?.*$/, '') : s.command ?? s.transport
    const status = s.findings.some(f => f.severity !== 'info') ? '' : s.unchecked || !isDatabaseLoaded() ? paint('1;33', '  NOT CHECKED') : paint('1;32', '  OK')
    console.log(`  ${s.name}  (${s.client}, ${what})${status}`)
    for (const f of s.findings) {
      console.log(`    ${label[f.severity]}  ${f.title}`)
      if (f.severity !== 'info') {
        console.log(`            Risk: ${f.risk}`)
        console.log(`            Fix:  ${f.fix}`)
      }
    }
    console.log('')
  }
  const { servers, high, medium } = r.summary
  if (r.incomplete) incomplete()
  if (high + medium === 0 && !r.incomplete) console.log(`  ${paint('1;32', 'CLEAN')}  ${servers} MCP server${servers === 1 ? '' : 's'} checked, nothing to fix.`)
  else console.log(`  ${servers} MCP server${servers === 1 ? '' : 's'} checked: ${high} high, ${medium} medium. Each one above says what to change.`)
  console.log('  Nothing was changed. "Malicious" is only said for versions listed in an advisory.')
  console.log('')
}

function printExposure(r: ExposureReport, wholeMachine = true): void {
  const { stats } = r
  console.log('')
  const n = (x: number) => x.toLocaleString('en-US')
  // Colour only on a real terminal, and never when NO_COLOR is set (no-color.org).
  const tty = process.stdout.isTTY && !process.env.NO_COLOR
  const green = (t: string) => (tty ? `\x1b[1;32m${t}\x1b[0m` : t)
  const red = (t: string) => (tty ? `\x1b[1;31m${t}\x1b[0m` : t)

  console.log('depguard exposure scan')
  console.log(`  Scanned:     ${n(stats.lockfiles)} lock files, ${n(stats.globalPackages)} global packages, ${n(stats.cacheEntries)} cached downloads (${n(stats.packagesChecked)} distinct versions)`)
  console.log(`  Under:       ${r.roots.join(', ')}`)
  console.log(`  Advisory DB: ${r.dbVersion} (${n(r.dbSize)} known-malicious packages)`)
  console.log('')

  const yellow = (t: string) => (tty ? `\x1b[1;33m${t}\x1b[0m` : t)
  const printIncomplete = () => {
    for (const reason of r.incomplete ?? []) console.log(`         - ${reason}`)
    for (const file of (r.unreadableLockfiles ?? []).slice(0, 10)) console.log(`             ${file}`)
    if ((r.unreadableLockfiles?.length ?? 0) > 10) console.log('             ... use --json for all of them')
    console.log('')
  }

  if (!r.exposed && r.incomplete) {
    console.log(`  ${yellow('INCOMPLETE')}  This is not a clean result: part of it could not be checked.`)
    printIncomplete()
    if (r.dbSize > 0 && stats.packagesChecked > 0) {
      console.log(`  None of the ${n(stats.packagesChecked)} package versions that could be read matches a known-malicious one.`)
      console.log('')
    }
    return
  }

  if (!r.exposed && stats.packagesChecked === 0) {
    console.log('  NOTHING TO CHECK  No lock files, installed packages or download caches were found here, so there is no answer yet.')
    console.log('         Run it without arguments to scan your whole home folder.')
    console.log('')
    return
  }

  if (!r.exposed) {
    const subject = wholeMachine ? 'This machine is' : 'What was scanned is'
    console.log(`  ${green('CLEAN')}  ${subject} not affected by any known npm malware.`)
    console.log(`         None of the ${n(stats.packagesChecked)} package versions found matches a known-malicious one.`)
    console.log('')
    console.log('  What this means:')
    console.log(`    - You are clear of every npm attack reported up to ${r.dbVersion}.`)
    console.log('    - Malware nobody has reported yet cannot be seen. Run this again when a new attack makes the news.')
    console.log('')
    return
  }

  console.log(`  ${red('EXPOSED')}  ${r.findings.length} known-malicious package version${r.findings.length === 1 ? '' : 's'} found${wholeMachine ? ' on this machine' : ''}`)
  console.log('')
  for (const f of r.findings) {
    console.log(`  ${f.name}@${f.version}`)
    for (const i of f.incidents) {
      console.log(`    ${i.cve ?? 'no id'}  ${i.description}${i.date ? ` (${i.date})` : ''}`)
    }
    for (const l of f.locations) {
      console.log(`    - ${describeLocation(l)}`)
      if (l.onDiskSince) console.log(`        on disk since ${l.onDiskSince.slice(0, 10)}`)
      for (const x of l.runsIn ?? []) console.log(`        could run in ${x.context}: ${x.path.join(' > ')}`)
      if (l.runsIn?.length === 0) console.log('        no import path found; a framework or a plugin may still load it')
    }
    console.log('')
  }
  if (r.incomplete) {
    console.log('  Not everything could be checked:')
    printIncomplete()
  }
  console.log('  What to do now:')
  r.nextSteps.forEach((step, i) => console.log(`    ${i + 1}. ${step}`))
  console.log('')
}

function emitSarif(log: SarifLog): void {
  const text = JSON.stringify(log, null, 2)
  const outFile = values.output
  if (outFile) {
    writeFileSync(outFile, text)
  } else {
    console.log(text)
  }
}

async function main() {
  const targetLicense = values['target-license'] ?? 'MIT'
  const json = values.json ?? false
  const format = values.format
  const limit = parseInt(values.limit ?? '10', 10)
  const threshold = parseInt(values.threshold ?? '60', 10)

  if (format && format !== 'sarif' && format !== 'json') {
    console.error(`Unknown --format '${format}'. Supported: sarif, json.`)
    process.exit(2)
  }

  // Signed daily advisory update: checked at most every 6 hours, never waits more than 3 s, fails open.
  const managesHook = command === 'hook' && (positionals[1] === 'install' || positionals[1] === 'uninstall')
  if (!managesHook && command !== 'stats') await initAdvisoryUpdates({ waitMs: 3000 })

  switch (command) {
    case undefined: {
      process.exit(await runStart())
      break
    }

    case 'audit': {
      const rawName = positionals[1]
      if (!rawName) {
        console.error('Usage: depguard-cli audit <package[@version]>')
        process.exit(1)
      }
      // Support name@version syntax (e.g. "express@4.17.1")
      const atIdx = rawName.lastIndexOf('@')
      const hasVersion = atIdx > 0 && !rawName.startsWith('@') || atIdx > rawName.indexOf('/')
      const name = hasVersion ? rawName.slice(0, atIdx) : rawName
      const version = hasVersion ? rawName.slice(atIdx + 1) : undefined
      const report = await audit(name, targetLicense, undefined, version)
      recordCall('depguard_audit', { packagesAudited: 1 })
      if (format === 'sarif') {
        emitSarif(auditToSarif(report))
      } else {
        output(report, json)
      }
      if (report.unchecked) {
        process.stderr.write(`depguard: ${report.name} could not be fully checked, so no findings here does not mean clean.\n`)
        process.exit(3)
      }
      break
    }

    case 'search': {
      const keywords = positionals.slice(1).join(' ')
      if (!keywords) {
        console.error('Usage: depguard-cli search <keywords...>')
        process.exit(1)
      }
      const results = await search(keywords, { limit }).catch((err: Error) => {
        console.error(err.message)
        process.exit(3)
      })
      if (json) {
        output(results, true)
      } else {
        if (results.length === 0) console.log('No packages found.')
        for (const entry of results) {
          console.log(`  ${String(entry.score).padStart(3)}/100  ${entry.name}@${entry.version}`)
          if (entry.description) console.log(`         ${entry.description}`)
          console.log()
        }
      }
      break
    }

    case 'score': {
      const name = positionals[1]
      if (!name) {
        console.error('Usage: depguard-cli score <package>')
        process.exit(1)
      }
      const result = await score(name, { targetLicense })
      if (json) output(result, true)
      else if (result.total === null) console.log(`No score for ${name}: it could not be checked.\n${result.warnings.map(w => `  - ${w}`).join('\n')}`)
      else output(result, false)
      if (result.total === null) process.exit(3)
      break
    }

    case 'should-use': {
      const intent = positionals.slice(1).join(' ')
      if (!intent) {
        console.error('Usage: depguard-cli should-use <intent...>')
        process.exit(1)
      }
      const rec = await shouldUse(intent, { threshold, targetLicense, limit: 5 })
      output(rec, json)
      if (rec.unchecked) process.exit(3)
      break
    }

    case 'guard': {
      const name = positionals[1]
      if (!name) {
        console.error('Usage: depguard-cli guard <package[@version]>')
        process.exit(1)
      }
      const minAge = values['min-age'] === undefined ? undefined : parseMinAge(values['min-age'])
      if (minAge === null) {
        console.error('--min-age takes hours or a duration: 24, 24h, 3d, 90m, or 0 to turn the wait off')
        process.exit(1)
      }
      const result = await guardInstall(name, {
        threshold: values.threshold === undefined ? undefined : threshold,
        targetLicense,
        block: values.block ?? false,
        minAgeHours: minAge,
      })
      recordCall('depguard_guard', {
        packagesAudited: 1,
        threatsBlocked: result.decision === 'block' ? 1 : 0,
      })
      if (json) {
        output(result, true)
      } else {
        const icon = result.decision === 'allow' ? 'ALLOW' : result.decision === 'warn' ? 'WARN' : 'BLOCK'
        console.log(`\n[${icon}] ${result.package}`)
        if (result.score !== null) console.log(`  Quality score: ${result.score}/100`)
        for (const reason of result.reasons) console.log(`  - ${reason}`)
        if (result.releaseSignals?.level === 'notice') {
          for (const s of result.releaseSignals.signals) console.log(`  i ${result.releaseSignals.version}: ${s.fact} (often an honest change)`)
        }
        console.log()
      }
      if (result.decision === 'block') process.exit(1)
      if (guardIncomplete(result)) process.exit(3)
      break
    }

    case 'sweep': {
      const projectPath = positionals[1] ?? process.cwd()
      const result = await sweep(projectPath, {
        includeDevDependencies: values['include-dev'] ?? false,
      })
      if (json) {
        output(result, true)
      } else {
        console.log(`\nScanned ${result.scannedFiles} files, ${result.totalDependencies} dependencies\n`)
        if (result.unused.length > 0) {
          console.log(`Unused (${result.unused.length}):`)
          for (const dep of result.unused) {
            const size = dep.estimatedSizeKB ? ` (~${dep.estimatedSizeKB} KB)` : ''
            console.log(`  - ${dep.name}@${dep.version}${size}`)
          }
        }
        if (result.maybeUnused.length > 0) {
          console.log(`\nMaybe unused (${result.maybeUnused.length}):`)
          for (const dep of result.maybeUnused) {
            console.log(`  ? ${dep.name}@${dep.version}`)
          }
        }
        if (result.unused.length === 0 && result.maybeUnused.length === 0) {
          console.log('All dependencies appear to be in use.')
        }
        if (result.estimatedSavingsKB > 0) {
          console.log(`\nEstimated savings: ~${result.estimatedSavingsKB} KB`)
        }
        console.log(`\nNote: ${result.note}`)
        console.log()
      }
      break
    }

    case 'audit-deep': {
      const name = positionals[1]
      if (!name) {
        console.error('Usage: depguard-cli audit-deep <package>')
        process.exit(1)
      }
      const result = await auditTransitive(name, {
        maxDepth: 5,
        targetLicense,
      })
      if (json) {
        output(result, true)
      } else {
        console.log(`\nTransitive dependency tree for ${result.root}@${result.rootVersion}`)
        console.log(`  Depth: ${result.maxDepthReached}/${result.maxDepthLimit}`)
        console.log(`  Total packages: ${result.uniquePackages}`)
        console.log(`  Circular deps: ${result.circularDeps.length}`)
        const v = result.aggregateVulnerabilities
        if (v.total > 0) {
          console.log(`\n  Vulnerabilities: ${v.total} (critical: ${v.critical}, high: ${v.high}, moderate: ${v.moderate}, low: ${v.low})`)
          for (const pkg of v.byPackage) {
            console.log(`    - ${pkg.name} (depth ${pkg.depth}): ${pkg.total} vulns${pkg.critical > 0 ? ' [CRITICAL]' : ''}`)
          }
        } else if (result.notFound) {
          console.log('\n  NOT FOUND  There is nothing to check under this name. Use the name only, without a version.')
        } else if (result.unchecked) {
          console.log(`\n  INCOMPLETE  ${result.unchecked.length} package(s) could not be checked. This is not a clean result.`)
        } else {
          console.log(`\n  No vulnerabilities found in dependency tree`)
        }
        if (result.warnings.length > 0) {
          console.log(`\n  Warnings:`)
          for (const w of result.warnings) console.log(`    - ${w}`)
        }
        console.log()
      }
      if (result.notFound) process.exit(1)
      if (result.unchecked) process.exit(3)
      break
    }

    case 'review': {
      const projectPath = positionals[1] ?? process.cwd()
      const mode = values.full ? 'full' as const : 'quick' as const
      const result = await review(projectPath, { mode })
      recordCall('depguard_review', { reviewFindings: result.totalFindings })
      if (json) {
        output(result, true)
      } else {
        console.log(`\nAI Code Review (${result.mode} mode) — ${result.filesAnalyzed} files`)
        console.log(`${result.summary}\n`)
        if (result.findings.length > 0) {
          for (const f of result.findings) {
            const icon = f.severity === 'error' ? 'ERROR' : f.severity === 'warning' ? 'WARN' : 'INFO'
            console.log(`  [${icon}] ${f.type} — ${f.file}:${f.line}`)
            console.log(`         ${f.code}`)
            console.log(`         ${f.suggestion}\n`)
          }
        }
        console.log(`Note: ${result.note}\n`)
      }
      break
    }

    case 'sbom': {
      const pkgPath = positionals[1]
      if (!pkgPath) {
        console.error('Usage: depguard-cli sbom <path-to-package.json> [--include-vex] [--include-dev] [--output <file>]')
        process.exit(1)
      }
      const bom = await generateSBOM(pkgPath, {
        includeVex: values['include-vex'] ?? false,
        includeDevDependencies: values['include-dev'] ?? false,
        targetLicense,
      })
      recordCall('depguard_sbom', { packagesAudited: bom.components?.length ?? 0 })
      const serialized = JSON.stringify(bom, null, 2)
      if (values.output) {
        writeFileSync(values.output, serialized + '\n')
        console.error(`Wrote CycloneDX 1.6 SBOM to ${values.output} (${bom.components?.length ?? 0} components)`)
      } else {
        process.stdout.write(serialized + '\n')
      }
      if (bom.metadata?.properties?.some(p => p.name === 'depguard:vulnerabilitiesNotChecked')) {
        process.stderr.write('depguard: the vulnerability part of this SBOM is incomplete. See depguard:vulnerabilitiesNotChecked in its metadata.\n')
        process.exitCode = 3
      }
      break
    }

    case 'remediate': {
      const pkgPath = positionals[1]
      if (!pkgPath) {
        console.error('Usage: depguard-cli remediate <path-to-package.json> [--include-dev] [--json]')
        process.exit(1)
      }
      const report = await remediate(pkgPath, {
        includeDevDependencies: values['include-dev'] ?? false,
        targetLicense,
      })
      recordCall('depguard_remediate', { packagesAudited: report.totalRemediations })
      if (json) {
        output(report, true)
      } else {
        const sev = report.summary
        console.log('')
        console.log(`Project: ${pkgPath}`)
        if (report.incomplete) console.log('INCOMPLETE: part of the project could not be checked. See the warnings below.')
        console.log(`Total remediations: ${report.totalRemediations}`)
        console.log(`Vulnerable transitives: ${report.totalVulnerableTransitives}`)
        console.log(`Severity: ${sev.critical} critical, ${sev.high} high, ${sev.moderate} moderate, ${sev.low} low`)
        if (report.unattributed.length > 0) {
          console.log(`Unattributed (parent chain unresolved): ${report.unattributed.length}`)
        }
        console.log('')
        for (const r of report.remediations) {
          const tag = r.isDirectVulnerable ? 'DIRECT' : 'TRANSITIVE'
          console.log(`[${tag}] bump ${r.directDep}  (action: ${r.action})`)
          console.log(`  Severity: ${r.severityCounts.critical}c ${r.severityCounts.high}h ${r.severityCounts.moderate}m ${r.severityCounts.low}l   Total vulns: ${r.totalVulns}`)
          if (r.transitives.length > 0) {
            console.log(`  Pulls in: ${r.transitives.map(t => `${t.name}@${t.version}`).join(', ')}`)
          }
          console.log('')
        }
        if (report.warnings.length > 0) {
          console.log('Warnings:')
          for (const w of report.warnings) console.log(`  - ${w}`)
        }
      }
      if (report.incomplete) process.exit(3)
      break
    }

    case 'audit-project': {
      const filePath = positionals[1]
      if (!filePath) {
        console.error('Usage: depguard-cli audit-project <path/package.json>')
        process.exit(1)
      }
      const report = await auditProject(filePath, {
        includeDevDependencies: values['omit-dev'] ? false : values['include-dev'] || undefined,
        targetLicense,
      })
      recordCall('depguard_audit_project', { packagesAudited: report.total })
      if (format === 'sarif') {
        emitSarif(auditProjectToSarif(report, filePath))
      } else {
        output(report, json)
      }
      if (report.unchecked) process.stderr.write(`depguard: this audit is incomplete. Known vulnerabilities could not be checked for ${report.unchecked.length} package(s).\n`)
      if (report.unreadableLockfile) process.stderr.write(`depguard: this audit is incomplete. ${report.unreadableLockfile} could not be read, so transitive dependencies were not checked.\n`)
      // Exit code matches severity so CI fails on high/critical findings.
      if (report.summary.critical > 0 || report.summary.high > 0) process.exit(2)
      if (report.summary.moderate > 0 || report.summary.low > 0) process.exit(1)
      // Nothing found, but not everything was checked: a green build would be a false promise.
      if (report.unchecked || report.unreadableLockfile) process.exit(3)
      break
    }

    case 'check': {
      const report = checkProject(positionals[1] ?? process.cwd())
      recordCall('depguard_check', {})
      if (json) output(report, true)
      else printCheck(report)
      if (report.summary.fix > 0) process.exit(1)
      break
    }

    case 'reach': {
      const args = splitReachArgs(positionals.slice(1))
      if (args.path !== undefined && !existsSync(args.path)) {
        console.error(`No such folder: ${args.path}`)
        process.exit(1)
      }
      const report = analyzeReach(args.path, { package: args.package })
      recordCall('depguard_reach', {})
      if (json) output(report, true)
      else console.log(formatReach(report))
      // Not an alarm: reach describes a hypothesis, so only "not installed here" is an error.
      if (report.query && report.query.matches.length === 0) process.exit(1)
      break
    }

    case 'workspace-audit':
    case 'audit-workspace': {
      if (command === 'workspace-audit') {
        process.stderr.write("depguard: subcommand 'workspace-audit' is deprecated and will be removed in a future major release. Use 'audit-workspace' instead.\n")
      }
      const repoPath = positionals[1] ?? process.cwd()
      const result = auditWorkspace(repoPath)
      recordCall('depguard_audit_workspace', {
        threatsBlocked: result.summary.high,
      })
      if (format === 'sarif') {
        emitSarif(workspaceToSarif(result))
      } else if (json) {
        output(result, true)
      } else {
        printWorkspaceAudit(result)
      }
      if (result.summary.high > 0) process.exit(2)
      if (result.summary.warn > 0) process.exit(1)
      if (result.unread) process.exit(3)
      break
    }

    case 'exposure': {
      const roots = positionals.slice(1)
      const maxDepth = values['max-depth'] !== undefined ? parseInt(values['max-depth'], 10) : undefined
      if (maxDepth !== undefined && (isNaN(maxDepth) || maxDepth < 0)) {
        console.error('--max-depth must be a non-negative number')
        process.exit(1)
      }
      if (!json) process.stderr.write('Scanning lock files, installed packages and download caches...\n')
      const report = scanExposure({
        roots,
        maxDepth,
        includeGlobal: !values['skip-global'],
        includeCache: !values['skip-cache'],
      })
      recordCall('depguard_exposure', { threatsBlocked: report.findings.length })
      if (json) output(report, true)
      else printExposure(report, roots.length === 0 && !values['skip-global'] && !values['skip-cache'])
      if (report.exposed) process.exit(2)
      if (report.incomplete) process.exit(3)
      break
    }

    case 'mcp': {
      const projects = positionals.slice(1)
      if (!json) process.stderr.write('Reading MCP configs and checking each server...\n')
      const report = await auditMcpServers({ projects: projects.length ? projects : undefined, offline: values.offline })
      recordCall('depguard_mcp_audit', { threatsBlocked: report.servers.filter(s => s.findings.some(f => f.id === 'known-malicious')).length })
      if (json) output(report, true)
      else printMcpAudit(report)
      if (report.summary.high > 0) process.exit(2)
      if (report.incomplete) process.exit(3)
      break
    }

    case 'hook': {
      const sub = positionals[1]
      const agent = (values.agent ?? 'claude') as Agent
      if (!AGENTS.includes(agent)) {
        console.error(`Unknown --agent '${agent}'. Supported: ${AGENTS.join(', ')}.`)
        process.exit(1)
      }
      if (sub === 'install' || sub === 'uninstall') {
        const path = settingsPath(values.project ? 'project' : 'user', undefined, undefined, agent)
        if (sub === 'install') {
          const r = installHook(path, DEPGUARD_VERSION, agent)
          console.log(`depguard hook installed in ${tildify(r.path)}${r.backup ? ` (backup: ${tildify(r.backup)})` : ''}.`)
          // Codex ignores a hook until the user trusts it: never say it protects before that.
          // The trust is tied to the command, which has the version in it, so each update asks again.
          if (agent === 'codex') console.log('NOT ACTIVE YET: open Codex and trust the depguard hook (it asks when it opens, or type /hooks). Until then Codex skips it and nothing is checked, and "codex exec" does not warn you. Do this again after every depguard update.')
          console.log(`${agent === 'codex' ? 'After that, Codex' : `${AGENT_NAMES[agent]} now`} checks every npm, pnpm, yarn and bun install, and npx -y, before it runs.`)
          if (agent === 'claude') console.log('It stays silent unless a package is malicious (blocked) or risky (you are asked). Restart Claude Code to load it.')
          else console.log(`It stays silent unless a package is malicious (blocked) or risky (stopped, and ${AGENT_NAMES[agent]} is told to ask you).`)
          if (agent === 'gemini') console.log('Restart Gemini CLI to load it.')
        } else {
          console.log(uninstallHook(path, agent) ? `depguard hook removed from ${tildify(path)}.` : `No depguard hook in ${tildify(path)}.`)
        }
        break
      }
      // Called by the agent with the command on stdin. Never fails the tool call.
      let input = ''
      for await (const chunk of process.stdin) input += chunk
      try {
        const out = await runHook(JSON.parse(input), { agent })
        if (out) console.log(out)
      } catch { /* fail open */ }
      process.exit(0)
      break
    }

    case 'stats': {
      const stats = loadStats()
      if (json) {
        output(stats, true)
      } else {
        const formatNum = (n: number) => n >= 1_000_000 ? `${(n / 1_000_000).toFixed(1)}M` : n >= 1_000 ? `${(n / 1_000).toFixed(1)}K` : String(n)
        console.log('\n  depguard usage statistics (local only, never sent anywhere)\n')
        console.log(`  First used:          ${stats.firstUsed}`)
        console.log(`  Last used:           ${stats.lastUsed}`)
        console.log(`  Total calls:         ${formatNum(stats.totalCalls)}`)
        console.log(`  Tokens saved:        ${formatNum(stats.tokensEstimatedSaved)}`)
        console.log(`  Packages audited:    ${formatNum(stats.packagesAudited)}`)
        console.log(`  Threats blocked:     ${stats.threatsBlocked}`)
        console.log(`  Review findings:     ${stats.reviewFindings}`)
        if (Object.keys(stats.calls).length > 0) {
          console.log('\n  Calls by tool:')
          const sorted = Object.entries(stats.calls).sort((a, b) => b[1] - a[1])
          for (const [tool, count] of sorted) {
            console.log(`    ${tool.replace('depguard_', '')}: ${count}`)
          }
        }
        console.log('\n  Data stored in: ~/.depguard/stats.json')
        console.log('  Privacy: all data is local. Nothing is sent to any server.\n')
      }
      break
    }

    default:
      console.error(`Unknown command: ${command}. Run depguard-cli --help`)
      process.exit(1)
  }
}

main().catch(err => {
  console.error(err.message)
  process.exit(1)
})
} // end else --mcp
