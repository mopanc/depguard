import type { AuditReport, FetchFn, FixSuggestion, NpmAdvisory, SecurityFinding, VulnerabilitySummary } from './types.js'
import { fetchPackage, fetchDownloads, fetchAdvisories, lookupGitHubAdvisories, packageExists, isGitHubRateLimited } from './registry.js'
import { checkLicenseCompatibility } from './license.js'
import { analyzeScripts, scriptRisksToFindings } from './script-analysis.js'
import { analyzeCode } from './code-analysis.js'
import { satisfiesRange } from './semver.js'
import { analyzeMaintainers } from './maintainer-analysis.js'
import { analyzePublicationTimeline } from './publication-analysis.js'
import { disputedAdvisoryReason, getCompromisedIncidents, getIncidents, isDatabaseLoaded, DATABASE_MISSING } from './advisory-db.js'

const INSTALL_SCRIPT_NAMES = ['preinstall', 'install', 'postinstall']

/** Map GitHub severity to npm severity — unknown defaults to moderate (not low) for safety */
function mapGitHubSeverity(severity: string): NpmAdvisory['severity'] {
  switch (severity) {
    case 'critical': return 'critical'
    case 'high': return 'high'
    case 'medium': return 'moderate'
    case 'low': return 'low'
    default: return 'moderate' // Unknown severity → err on side of caution
  }
}

/**
 * Merge npm and GitHub advisories, deduplicating by URL.
 * GitHub advisories are converted to NpmAdvisory format.
 *
 * `name` is the npm package being audited. It's used to pick the correct
 * `vulnerabilities[]` entry when a GHSA spans multiple npm packages
 * (e.g. CVE-2023-22578 affects both `sequelize` and `@sequelize/core`,
 * with different vulnerable ranges per package). Without this, the [0]
 * entry's range would be applied regardless of which package we're auditing,
 * causing false positives like flagging `sequelize@6.37.8` (patched in 6.29.0)
 * because the `@sequelize/core` range (`< 7.0.0-alpha.20`) still matches.
 */
export function mergeAdvisories(
  npmAdvisories: NpmAdvisory[],
  ghAdvisories: NonNullable<Awaited<ReturnType<typeof lookupGitHubAdvisories>>>,
  currentVersion: string,
  name: string,
): NpmAdvisory[] {
  const seenUrls = new Set<string>()
  const seenCves = new Set<string>()
  const merged: NpmAdvisory[] = []

  // Add npm advisories first (npm bulk endpoint already filters by version)
  for (const adv of npmAdvisories) {
    seenUrls.add(adv.url)
    if (disputedAdvisoryReason(name, currentVersion, adv.url)) continue
    merged.push({ ...adv, source: 'npm' as const })
  }

  // Guard against non-array responses
  if (!Array.isArray(ghAdvisories)) return merged

  // Add GitHub advisories that aren't already covered
  for (const gh of ghAdvisories) {
    // Dedup by URL
    if (seenUrls.has(gh.html_url)) continue
    if (disputedAdvisoryReason(name, currentVersion, gh.html_url)) continue

    // Dedup by GHSA ID in npm URLs
    const ghsaInNpm = npmAdvisories.some(a => a.url.includes(gh.ghsa_id))
    if (ghsaInNpm) continue

    // Dedup by CVE ID — same vulnerability reported under different GHSA entries
    if (gh.cve_id) {
      if (seenCves.has(gh.cve_id)) continue
      seenCves.add(gh.cve_id)
    }

    // Pick the vulnerabilities[] entry that matches the audited package.
    // Falls back to [0] only if no entry matches (defensive — the GH API
    // shouldn't return advisories that don't list our package, but if it
    // does, [0] preserves prior behaviour for single-entry advisories).
    const vuln = gh.vulnerabilities?.find(
      v => v.package?.ecosystem === 'npm' && v.package?.name === name,
    ) ?? gh.vulnerabilities?.[0]
    const range = vuln?.vulnerable_version_range
    if (range && !satisfiesRange(currentVersion, range)) {
      continue // Current version is NOT in the vulnerable range — skip
    }

    merged.push({
      id: parseInt(gh.ghsa_id.replace(/\D/g, '').slice(0, 8)) || 0,
      title: gh.summary,
      severity: mapGitHubSeverity(gh.severity),
      url: gh.html_url,
      vulnerable_versions: range ?? '*',
      patched_versions: vuln?.first_patched_version ?? null,
      cwe: gh.cwes?.map(c => c.cwe_id),
      cvss: gh.cvss ? { score: gh.cvss.score, vectorString: gh.cvss.vector_string } : undefined,
      source: 'github',
    })
  }

  return merged
}

/** Warning emitted when registry metadata could not be fetched (report is degraded) */
export const PACKAGE_UNAVAILABLE_WARNING = 'Could not fetch package data from npm registry'
/** Warning emitted when the weekly download count is unknown (weeklyDownloads is then 0) */
export const DOWNLOADS_UNAVAILABLE_WARNING = 'Could not fetch download counts'
/** Warning emitted when npm has no package with this name */
export const PACKAGE_NOT_FOUND_WARNING = 'npm has no public package with this name'
/** Warning emitted when no source of known vulnerabilities answered (vulnerabilities is then empty) */
export const ADVISORIES_UNAVAILABLE_WARNING = 'Known vulnerabilities could not be checked: npm and GitHub did not answer. This is not a clean result'

/** First words of the warning about a version on the malware list */
const KNOWN_MALICIOUS = 'KNOWN MALICIOUS'

/** `chalk@5.6.1` is the package chalk at 5.6.1: read as one name, npm has no such package and nothing is found. */
function splitSpec(spec: string): [string, string | undefined] {
  const at = spec.lastIndexOf('@')
  return at > 0 ? [spec.slice(0, at), spec.slice(at + 1) || undefined] : [spec, undefined]
}

/**
 * What depguard's own malware list says about a version, as advisories, so that every count,
 * report and exit code sees it even when npm removed the package or did not answer.
 */
export function malwareAdvisories(name: string, version: string, known: NpmAdvisory[] = []): NpmAdvisory[] {
  // CWE-506 is embedded malicious code: npm already reports it
  if (known.some(a => a.cwe?.includes('CWE-506') || /malicious|malware/i.test(a.title))) return []
  return getCompromisedIncidents(name, version).slice(0, 1).map(i => ({
    id: 0,
    title: `Known malicious version: ${i.description}`,
    severity: 'critical' as const,
    url: `https://github.com/advisories?query=${encodeURIComponent(name)}+type%3Amalware`,
    vulnerable_versions: i.version,
    patched_versions: null,
  }))
}

/**
 * Produce a full audit report for an npm package.
 * Combines advisories from both npm registry and GitHub Advisory Database.
 * Never throws on network errors — returns a degraded report with warnings.
 */
export async function audit(
  spec: string,
  targetLicense = 'MIT',
  fetcher: FetchFn = globalThis.fetch,
  requested?: string,
): Promise<AuditReport> {
  const warnings: string[] = []
  const [name, inName] = requested === undefined ? splitSpec(spec) : [spec, undefined]

  const pkg = await fetchPackage(name, fetcher)
  const wanted = requested ?? inName
  // `latest` and other tags name a version; a range such as ^1.0.0 is audited at the latest one
  const tagged = inName !== undefined ? pkg?.['dist-tags']?.[inName] : undefined
  const range = inName !== undefined && !tagged && !/^[v=]?\d+\.\d+\.\d+(?:[-+].*)?$/.test(inName)
  const version = range ? undefined : tagged ?? (inName !== undefined ? wanted?.replace(/^[v=]/, '') : wanted)
  if (range) warnings.push(`${inName} is not an exact version: audited at the latest one`)

  if (!pkg) {
    // A private package (404) has nothing to look up; anything else was simply not checked.
    const missing = (await packageExists(name, fetcher)) === false
    const unchecked = !missing || !isDatabaseLoaded()
    const advisories = version ? malwareAdvisories(name, version) : []
    // npm removes malware, so a name it does not have may be one of those
    const removed = missing && !advisories.length ? getIncidents(name)[0] : undefined
    return {
      ...(unchecked ? { unchecked } : {}),
      ...(missing ? { notFound: true } : {}),
      name,
      version: version ?? 'unknown',
      license: null,
      description: '',
      lastPublish: null,
      weeklyDownloads: 0,
      versionCount: 0,
      dependencyCount: 0,
      hasInstallScripts: false,
      deprecated: false,
      vulnerabilities: summarize(advisories),
      scriptAnalysis: { suspicious: false, risks: [] },
      fixSuggestions: [],
      licenseCompatibility: checkLicenseCompatibility(null, targetLicense),
      warnings: [...advisories.map(a => `${KNOWN_MALICIOUS}: ${a.title}`), ...(removed ? [`Malware was published under this name before: ${removed.description}`] : []), ...warnings, PACKAGE_UNAVAILABLE_WARNING, ...(missing ? [PACKAGE_NOT_FOUND_WARNING] : []), ...(isDatabaseLoaded() ? [] : [DATABASE_MISSING])],
    }
  }

  const latestVersion = pkg['dist-tags']?.latest ?? Object.keys(pkg.versions).pop() ?? 'unknown'
  // Use the requested version if provided, otherwise fall back to latest
  const auditVersion = version ?? latestVersion
  const versionData = pkg.versions[auditVersion] ?? pkg.versions[latestVersion]

  if (version && !pkg.versions[version]) {
    warnings.push(`Requested version ${version} not found in registry — using metadata from ${latestVersion}`)
  }

  // Fetch downloads, npm advisories, and GitHub advisories concurrently
  const [downloads, npmAnswer, ghAnswer] = await Promise.all([
    fetchDownloads(name, fetcher).catch(() => {
      warnings.push(DOWNLOADS_UNAVAILABLE_WARNING)
      return 0
    }),
    fetchAdvisories(name, auditVersion, fetcher).catch(() => null),
    lookupGitHubAdvisories(name, fetcher),
  ])

  // Both sources carry the same reviewed advisories, so one answer is enough.
  const noAnswer = npmAnswer === null && ghAnswer === null
  const unchecked = noAnswer || !isDatabaseLoaded()
  if (noAnswer) warnings.push(ADVISORIES_UNAVAILABLE_WARNING)
  if (!isDatabaseLoaded()) warnings.push(DATABASE_MISSING)
  const npmAdvisories = npmAnswer ?? []
  const ghAdvisories = ghAnswer ?? []

  const reported = mergeAdvisories(npmAdvisories, ghAdvisories, auditVersion, name)
  const advisories = [...reported, ...malwareAdvisories(name, auditVersion, reported)]
  const incident = getCompromisedIncidents(name, auditVersion)[0]
  if (incident) warnings.unshift(`${KNOWN_MALICIOUS}: ${incident.description}`)
  const disputedUrls = new Set([
    ...npmAdvisories.map(a => a.url),
    ...(Array.isArray(ghAdvisories) ? ghAdvisories.map(g => g.html_url) : []),
  ].filter(url => disputedAdvisoryReason(name, auditVersion, url)))
  for (const url of disputedUrls) {
    warnings.push(`Advisory ${url} is not counted: it calls this package malicious, which depguard does not consider established (${disputedAdvisoryReason(name, auditVersion, url)})`)
  }

  const license = versionData?.license ?? pkg.license ?? null
  const deps = versionData?.dependencies ?? {}
  const scripts = versionData?.scripts ?? {}

  const hasInstallScripts = INSTALL_SCRIPT_NAMES.some(s => s in scripts)
  const deprecated = !!versionData?.deprecated
  const scriptResult = analyzeScripts(scripts as Record<string, string>)

  if (deprecated) {
    warnings.push(`Package is deprecated: ${versionData?.deprecated}`)
  }

  if (hasInstallScripts) {
    warnings.push('Package has install scripts — review carefully')
  }

  if (scriptResult.suspicious) {
    const criticalCount = scriptResult.risks.filter(r => r.severity === 'critical').length
    const highCount = scriptResult.risks.filter(r => r.severity === 'high').length
    if (criticalCount > 0) {
      warnings.push(`CRITICAL: ${criticalCount} suspicious pattern(s) found in install scripts`)
    }
    if (highCount > 0) {
      warnings.push(`WARNING: ${highCount} potentially dangerous pattern(s) found in install scripts`)
    }
  }

  const vulnerabilities = summarize(advisories)

  // Generate fix suggestions from advisories
  const fixSuggestions: FixSuggestion[] = advisories.map(adv => ({
    vulnerability: adv.title,
    severity: adv.severity,
    currentVersion: auditVersion,
    fixVersion: adv.patched_versions ?? null,
    action: adv.patched_versions ? 'upgrade' as const : 'no-fix-available' as const,
  }))

  const licenseCompat = checkLicenseCompatibility(license, targetLicense)

  // Static code analysis: download tarball and scan for suspicious patterns
  const codeAnalysisResult = await analyzeCode(
    name,
    auditVersion,
    pkg.description ?? '',
    pkg.keywords ?? [],
    fetcher,
  ).catch(() => ({
    hasFinding: false,
    findings: [] as SecurityFinding[],
    filesAnalyzed: 0,
    skipped: true,
    skipReason: 'Code analysis failed',
  }))

  // Merge security findings from install scripts + code analysis
  const scriptFindings = scriptRisksToFindings(scriptResult)
  const allFindings = [...scriptFindings, ...codeAnalysisResult.findings]

  if (codeAnalysisResult.hasFinding) {
    const criticalCount = codeAnalysisResult.findings.filter(f => f.severity === 'critical').length
    const highCount = codeAnalysisResult.findings.filter(f => f.severity === 'high').length
    if (criticalCount > 0) {
      warnings.push(`CODE ANALYSIS: ${criticalCount} critical finding(s) in package source code`)
    }
    if (highCount > 0) {
      warnings.push(`CODE ANALYSIS: ${highCount} high-severity finding(s) in package source code`)
    }
  }

  // Compute last publish date
  const times = Object.entries(pkg.time)
    .filter(([key]) => key !== 'created' && key !== 'modified')
    .map(([, val]) => val)
    .sort()
  const lastPublish = times.length > 0 ? times[times.length - 1] : null

  return {
    name,
    version: auditVersion,
    license: typeof license === 'string' ? license : null,
    description: pkg.description ?? '',
    lastPublish,
    weeklyDownloads: downloads,
    versionCount: Object.keys(pkg.versions).length,
    dependencyCount: Object.keys(deps).length,
    hasInstallScripts,
    deprecated,
    vulnerabilities,
    ...(unchecked ? { unchecked } : {}),
    scriptAnalysis: scriptResult,
    fixSuggestions,
    licenseCompatibility: licenseCompat,
    maintainerAnalysis: analyzeMaintainers(pkg),
    publicationAnalysis: analyzePublicationTimeline(pkg),
    securityFindings: allFindings.length > 0 ? allFindings : undefined,
    codeAnalysis: {
      hasFinding: codeAnalysisResult.hasFinding,
      findings: codeAnalysisResult.findings,
      filesAnalyzed: codeAnalysisResult.filesAnalyzed,
      skipped: codeAnalysisResult.skipped,
      skipReason: codeAnalysisResult.skipReason,
    },
    warnings: isGitHubRateLimited()
      ? [...warnings, 'GitHub Advisory API rate limit reached. Audit used npm advisories only. Set GITHUB_TOKEN for full coverage (5,000 req/hour).']
      : warnings,
  }
}

function summarize(advisories: NpmAdvisory[]): VulnerabilitySummary {
  const count = (severity: NpmAdvisory['severity']) => advisories.filter(a => a.severity === severity).length
  return { total: advisories.length, critical: count('critical'), high: count('high'), moderate: count('moderate'), low: count('low'), advisories }
}
