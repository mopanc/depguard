import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import type { AuditReport, FetchFn, GuardDecision, NpmAdvisory } from './types.js'
import { malwareAdvisories, audit } from './audit.js'
import { findLockfile, getInstalledPackages, getDependencyParents, isEmptyNpmLock } from './lockfile.js'
import type { InstalledPackage } from './lockfile.js'
import { projectDecision } from './project-decision.js'
import { fetchBulkAdvisories } from './registry.js'
import { disputedAdvisoryReason, isDatabaseLoaded } from './advisory-db.js'

/** Options for bulk audit */
export interface BulkAuditOptions {
  targetLicense?: string
  concurrency?: number
  fetcher?: FetchFn
  /** Exact version to audit per package name. Packages not listed are audited at their latest version. */
  versions?: Map<string, string>
}

/** Vulnerability entry for a transitive dependency */
export interface TransitiveVulnerability {
  name: string
  version: string
  advisories: NpmAdvisory[]
  /**
   * Direct deps (declared in package.json) that pull this transitive
   * into the install tree. Empty array means the parent chain could not
   * be resolved (older lockfile format, parse error, or the lockfile
   * format is not yet supported by getDependencyParents).
   */
  pulledInBy: string[]
}

/** Bulk audit result */
export interface BulkAuditReport {
  total: number
  clean: number
  vulnerable: number
  deprecated: number
  results: AuditReport[]
  summary: {
    critical: number
    high: number
    moderate: number
    low: number
  }
  /** Vulnerabilities found in transitive dependencies (from lock file) */
  transitiveSummary?: {
    totalDeps: number
    vulnerable: number
    critical: number
    high: number
    moderate: number
    low: number
    details: TransitiveVulnerability[]
  }
  /** Audit of the packageManager specified in package.json (e.g. yarn, pnpm) */
  packageManagerAudit?: AuditReport
  /** Packages whose known vulnerabilities could not be looked up: unknown, and not counted as clean. */
  unchecked?: string[]
  /** Names npm does not have (made up, private or removed): not counted as clean. */
  notFound?: string[]
  /** The lock file exists but no package could be read from it, so transitive dependencies were not checked. */
  unreadableLockfile?: string
  warnings?: string[]
}

/**
 * Audit multiple packages concurrently with controlled parallelism.
 * Defaults to 5 concurrent requests to stay within rate limits.
 */
export async function auditBulk(
  packages: string[],
  options: BulkAuditOptions = {},
): Promise<BulkAuditReport> {
  const {
    targetLicense = 'MIT',
    concurrency = 5,
    fetcher = globalThis.fetch,
    versions,
  } = options

  if (packages.length === 0) {
    return { total: 0, clean: 0, vulnerable: 0, deprecated: 0, results: [], summary: { critical: 0, high: 0, moderate: 0, low: 0 } }
  }

  const results: AuditReport[] = []

  // Process in batches to respect rate limits
  for (let i = 0; i < packages.length; i += concurrency) {
    const batch = packages.slice(i, i + concurrency)
    const batchResults = await Promise.all(
      batch.map(name => audit(name, targetLicense, fetcher, versions?.get(name))),
    )
    results.push(...batchResults)
  }

  const summary = {
    critical: 0,
    high: 0,
    moderate: 0,
    low: 0,
  }

  let vulnerable = 0
  let deprecated = 0

  for (const r of results) {
    summary.critical += r.vulnerabilities.critical
    summary.high += r.vulnerabilities.high
    summary.moderate += r.vulnerabilities.moderate
    summary.low += r.vulnerabilities.low
    if (r.vulnerabilities.total > 0) vulnerable++
    if (r.deprecated) deprecated++
  }

  const unchecked = results.filter(r => r.unchecked && r.vulnerabilities.total === 0).map(r => r.name)

  const notFound = results.filter(r => r.notFound && !r.unchecked && r.vulnerabilities.total === 0).map(r => r.name)
  const notes = [
    ...(unchecked.length ? [uncheckedWarning(unchecked)] : []),
    ...(notFound.length ? [`npm has no public package called ${notFound.slice(0, 5).join(', ')}${notFound.length > 5 ? ', ...' : ''}: private, removed or made up. Nothing about ${notFound.length === 1 ? 'it' : 'them'} was checked.`] : []),
  ]

  return {
    total: results.length,
    clean: results.length - vulnerable - unchecked.length - notFound.length,
    vulnerable,
    deprecated,
    results,
    summary,
    ...(unchecked.length > 0 ? { unchecked } : {}),
    ...(notFound.length > 0 ? { notFound } : {}),
    ...(notes.length > 0 ? { warnings: notes } : {}),
  }
}

function uncheckedWarning(names: string[]): string {
  const why = isDatabaseLoaded() ? 'because npm did not answer' : 'because depguard\'s list of known malware could not be loaded or npm did not answer'
  return `Known vulnerabilities could not be checked for ${names.length} package(s), ${why}: ` +
    `${names.slice(0, 5).join(', ')}${names.length > 5 ? ', ...' : ''}. This audit is incomplete, not clean: run it again.`
}

/** Options for project audit */
export interface ProjectAuditOptions extends BulkAuditOptions {
  /** Default: true when there is a lock file, because installing from it brings them too. */
  includeDevDependencies?: boolean
}

/** Project audit result: the bulk report, with the same allow/warn/block answer as `guard`. */
export interface ProjectAuditReport extends BulkAuditReport {
  decision: GuardDecision
  reasons: string[]
}

/**
 * Audit all dependencies from a package.json file.
 *
 * When a lock file is present (npm, pnpm, yarn or bun):
 * - Direct deps get a full audit (vulnerabilities, code analysis, scripts, license)
 *   at the version recorded in the lock file
 * - EVERY other installed copy (transitive, nested, duplicated at several
 *   versions) is checked for known vulnerabilities via the npm bulk advisory endpoint
 * - Results include both direct audit reports and a transitive vulnerability summary
 *
 * Without a lock file:
 * - Falls back to auditing direct deps only (with a warning)
 */
export async function auditProject(
  packageJsonPath: string,
  options: ProjectAuditOptions = {},
): Promise<ProjectAuditReport> {
  const { report, installed, hasDependencies } = await collectProject(packageJsonPath, options)
  // First, so that an agent reads the answer before the details
  return { ...projectDecision(report, installed, hasDependencies), ...report }
}

async function collectProject(
  packageJsonPath: string,
  options: ProjectAuditOptions,
): Promise<{ report: BulkAuditReport; installed: InstalledPackage[]; hasDependencies: boolean }> {
  const { includeDevDependencies, ...bulkOptions } = options
  const warnings: string[] = []

  const raw = readFileSync(packageJsonPath, 'utf-8')
  const pkg = JSON.parse(raw) as {
    dependencies?: Record<string, string>
    devDependencies?: Record<string, string>
    optionalDependencies?: Record<string, string>
    workspaces?: unknown
    license?: string
    packageManager?: string
  }

  const deps = Object.keys(pkg.dependencies ?? {})
  // Read the lock file first: direct deps must be audited at the version that
  // is actually installed, not at the registry's latest.
  const projectDir = dirname(packageJsonPath)
  const installed = getInstalledPackages(projectDir)
  const hasDependencies = [pkg.dependencies, pkg.devDependencies, pkg.optionalDependencies].some(d => Object.keys(d ?? {}).length > 0)

  // An install from a lock file brings the devDependencies too, and runs their install scripts
  const devDeps = includeDevDependencies ?? installed.length > 0 ? Object.keys(pkg.devDependencies ?? {}) : []
  const directPackages = [...new Set([...deps, ...devDeps])]

  // Use project license as target if not explicitly set
  if (!bulkOptions.targetLicense && pkg.license) {
    bulkOptions.targetLicense = pkg.license
  }

  // Audit packageManager if specified (e.g. "yarn@4.5.3", "pnpm@10.32.1")
  let packageManagerAudit: AuditReport | undefined
  if (pkg.packageManager) {
    const match = pkg.packageManager.match(/^(.+)@(.+)$/)
    if (match) {
      const [, pmName, pmVersion] = match
      const fetcher = bulkOptions.fetcher ?? globalThis.fetch
      packageManagerAudit = await audit(pmName, bulkOptions.targetLicense ?? 'MIT', fetcher, pmVersion)
      if (packageManagerAudit.vulnerabilities.total > 0) {
        warnings.push(
          `packageManager "${pkg.packageManager}" has ${packageManagerAudit.vulnerabilities.total} known vulnerability(ies). ` +
          `Consider updating to a patched version.`,
        )
      }
    }
  }

  if (installed.length === 0) {
    const lockfile = findLockfile(projectDir)
    // A project with no dependencies has an empty lock file, and nothing is missing from the audit.
    const nothingToAudit = lockfile !== undefined && !hasDependencies && !pkg.workspaces && isEmptyNpmLock(join(projectDir, lockfile))
    if (!nothingToAudit) {
      warnings.push(
        (lockfile
          ? `No installed package could be read from ${lockfile}: it is empty, out of date or damaged. `
          : 'No lock file found (package-lock.json, npm-shrinkwrap.json, pnpm-lock.yaml, yarn.lock or bun.lock). ') +
        'Direct dependencies were audited at their latest published version, which may differ from what you would install, ' +
        'and transitive dependencies were not checked. Run your package manager\'s install to generate a lock file for full coverage.',
      )
    }
    const directOnly = await auditBulk(directPackages, bulkOptions)
    const all = [...warnings, ...(directOnly.warnings ?? [])]
    const report = { ...directOnly, packageManagerAudit, ...(lockfile && !nothingToAudit ? { unreadableLockfile: lockfile } : {}), ...(all.length > 0 ? { warnings: all } : {}) }
    return { report, installed, hasDependencies: hasDependencies || Boolean(pkg.workspaces) }
  }

  const directVersions = new Map<string, string>()
  const unresolved: string[] = []
  for (const name of directPackages) {
    const version = directInstalledVersion(name, installed)
    if (version) directVersions.set(name, version)
    else unresolved.push(name)
  }
  if (unresolved.length > 0) {
    warnings.push(
      `Could not determine the installed version of ${unresolved.join(', ')} from the lock file; ` +
      'audited the latest published version instead.',
    )
  }

  // Full audit on direct dependencies (code analysis, scripts, license, etc.)
  const directReport = await auditBulk(directPackages, { ...bulkOptions, versions: directVersions })

  // Every other installed copy is transitive, including nested copies of a
  // direct dependency's name at a different version.
  const transitiveVersions = new Map<string, Set<string>>()
  for (const p of installed) {
    if (directVersions.get(p.name) === p.version) continue
    const set = transitiveVersions.get(p.name) ?? new Set<string>()
    set.add(p.version)
    transitiveVersions.set(p.name, set)
  }

  // The bulk endpoint takes one version per name per request, so a package
  // installed at several versions is checked across several "layers". Each
  // advisory is then attributed to the exact version it was returned for.
  const layers: Map<string, string>[] = []
  for (const [name, versions] of transitiveVersions) {
    [...versions].forEach((version, i) => {
      if (!layers[i]) layers[i] = new Map()
      layers[i].set(name, version)
    })
  }

  const fetcher = bulkOptions.fetcher ?? globalThis.fetch
  const transitiveFindings: Array<{ name: string; version: string; advisories: NpmAdvisory[] }> = []
  const unchecked = new Set(directReport.unchecked)
  for (const layer of layers) {
    const advisories = await fetchBulkAdvisories(layer, fetcher, unchecked)
    for (const [name, version] of layer) {
      const reported = (advisories.get(name) ?? []).filter(a => !disputedAdvisoryReason(name, version, a.url))
      const list = [...reported, ...malwareAdvisories(name, version, reported)]
      if (list.length === 0) continue
      transitiveFindings.push({ name, version, advisories: list })
    }
  }
  const totalTransitive = [...transitiveVersions.values()].reduce((n, set) => n + set.size, 0)

  // Resolve which direct dep(s) pull each transitive in. Empty if the
  // lockfile format isn't supported yet or the file is malformed.
  const parentMap = getDependencyParents(projectDir)

  // Build transitive summary
  const transitiveDetails: TransitiveVulnerability[] = []
  let tCritical = 0, tHigh = 0, tModerate = 0, tLow = 0

  for (const { name, version, advisories } of transitiveFindings) {
    const pulledInBy = [...(parentMap.get(name) ?? [])].sort()
    transitiveDetails.push({ name, version, advisories, pulledInBy })
    for (const adv of advisories) {
      switch (adv.severity) {
        case 'critical': tCritical++; break
        case 'high': tHigh++; break
        case 'moderate': tModerate++; break
        case 'low': tLow++; break
      }
    }
  }

  if (unchecked.size > 0) warnings.push(uncheckedWarning([...unchecked]))
  warnings.push(...(directReport.warnings ?? []).filter(w => w.startsWith('npm has no public package')))

  // Merge transitive vulns into the overall summary
  const mergedSummary = {
    critical: directReport.summary.critical + tCritical,
    high: directReport.summary.high + tHigh,
    moderate: directReport.summary.moderate + tModerate,
    low: directReport.summary.low + tLow,
  }

  if (transitiveDetails.length > 0) {
    warnings.push(
      `Found ${transitiveDetails.length} transitive dependency(ies) with known vulnerabilities. ` +
      `These are not direct dependencies but are installed in your project via the dependency tree.`,
    )
  }

  const report = {
    ...directReport,
    summary: mergedSummary,
    transitiveSummary: {
      totalDeps: totalTransitive,
      vulnerable: transitiveDetails.length,
      critical: tCritical,
      high: tHigh,
      moderate: tModerate,
      low: tLow,
      details: transitiveDetails,
    },
    packageManagerAudit,
    ...(unchecked.size > 0 ? { unchecked: [...unchecked] } : {}),
    warnings: warnings.length > 0 ? warnings : undefined,
  }
  return { report, installed, hasDependencies }
}

/**
 * The version of a direct dependency installed at the project root.
 * npm lock files record the hoisted copy at node_modules/<name>; for other
 * formats it is only certain when the lock file holds a single version.
 */
function directInstalledVersion(name: string, installed: InstalledPackage[]): string | undefined {
  const copies = installed.filter(p => p.name === name)
  const hoisted = copies.find(p => p.path === `node_modules/${name}`)
  if (hoisted) return hoisted.version
  const versions = new Set(copies.map(p => p.version))
  return versions.size === 1 ? [...versions][0] : undefined
}
