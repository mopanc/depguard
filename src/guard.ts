/**
 * Pre-install guardian and AI hallucination guard.
 *
 * Verifies that npm packages exist, checks for typosquatting against popular
 * packages, and runs a quick audit to produce an allow/warn/block decision.
 *
 * Zero dependencies — uses only depguard internals.
 */

import type { GuardResult, GuardOptions, VerifyResult, VerifyOptions, NpmPackageData } from './types.js'
import { fetchPackage, packageExists } from './registry.js'
import { audit } from './audit.js'
import { score } from './scorer.js'
import { getCompromisedIncidents, getIncidents, isSecurityPlaceholder } from './advisory-db.js'
import { releaseSignals } from './release-signals.js'
import { releaseAge, resolveMinAgeHours, isExcludedFromMinAge, formatAge, formatWait } from './release-age.js'
import type { ReleaseAge } from './release-age.js'

/** Release signals are checked only for releases this recent: older ones are covered by advisories. */
const RECENT_RELEASE_DAYS = 30

/**
 * A package with this many weekly downloads and more than a year on npm is not reported as a
 * typosquat: lookalike packages do not keep that kind of use. Short names such as `tsc` sit
 * one letter away from several popular packages, and asking about them helps nobody.
 */
const ESTABLISHED_WEEKLY_DOWNLOADS = 50_000

/**
 * Top ~100 popular npm packages for typosquatting detection.
 * Curated from npm weekly download rankings.
 */
const POPULAR_PACKAGES: string[] = [
  // Web frameworks
  'express', 'fastify', 'koa', 'next', 'nuxt', 'hapi',
  // Frontend
  'react', 'vue', 'angular', 'svelte', 'solid-js', 'preact',
  'react-dom', 'react-router', 'react-query',
  // Utilities
  'lodash', 'underscore', 'ramda', 'immer', 'date-fns', 'dayjs', 'moment',
  'uuid', 'nanoid', 'debug', 'dotenv',
  // HTTP
  'axios', 'node-fetch', 'got', 'superagent', 'request',
  // CLI
  'commander', 'yargs', 'inquirer', 'ora', 'chalk', 'minimist', 'meow',
  // Build tools
  'webpack', 'rollup', 'esbuild', 'vite', 'parcel', 'turbo',
  'typescript', 'babel', 'swc', 'tsup', 'unbuild', 'tsx', 'ts-node',
  // Testing
  'jest', 'mocha', 'vitest', 'ava', 'tap', 'cypress', 'playwright',
  'puppeteer', 'supertest', 'nock', 'sinon', 'chai', 'nyc', 'c8',
  // Linting / formatting
  'eslint', 'prettier', 'stylelint',
  // Database
  'mongoose', 'sequelize', 'prisma', 'knex', 'pg', 'mysql', 'mysql2',
  'redis', 'ioredis', 'sqlite3', 'better-sqlite3', 'typeorm',
  // Validation
  'zod', 'joi', 'ajv', 'yup',
  // Auth / security
  'passport', 'jsonwebtoken', 'bcrypt', 'bcryptjs', 'helmet', 'cors',
  // Logging
  'winston', 'pino', 'bunyan', 'morgan',
  // File / process
  'rimraf', 'glob', 'globby', 'fs-extra', 'chokidar', 'sharp', 'jimp',
  'nodemon', 'pm2', 'concurrently',
  // Middleware
  'body-parser', 'cookie-parser', 'compression', 'multer',
  // Email / network
  'nodemailer', 'socket.io', 'ws',
  // State management
  'redux', 'mobx', 'zustand', 'jotai', 'recoil', 'rxjs',
  // CSS
  'tailwindcss', 'postcss', 'sass', 'less', 'autoprefixer',
  // GraphQL
  'graphql', 'apollo-server',
  // Misc
  'cheerio', 'marked', 'highlight.js', 'storybook', 'lerna', 'nx',
  'formik', 'swr',
]

/**
 * Compute Levenshtein edit distance between two strings.
 */
export function levenshtein(a: string, b: string): number {
  const m = a.length
  const n = b.length
  const dp: number[][] = Array.from({ length: m + 1 }, (_, i) =>
    Array.from({ length: n + 1 }, (_, j) => (i === 0 ? j : j === 0 ? i : 0)),
  )
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      dp[i][j] = a[i - 1] === b[j - 1]
        ? dp[i - 1][j - 1]
        : 1 + Math.min(dp[i - 1][j], dp[i][j - 1], dp[i - 1][j - 1])
    }
  }
  return dp[m][n]
}

/**
 * Find popular packages within edit distance of the given name.
 * Returns empty array if the name is itself in the popular list.
 */
export function findSimilarPackages(name: string, maxDistance = 2): string[] {
  const lower = name.toLowerCase()
  // If it's an exact match to a popular package, no typosquatting
  if (POPULAR_PACKAGES.includes(lower)) return []

  const similar: Array<{ name: string; distance: number }> = []
  for (const pkg of POPULAR_PACKAGES) {
    // Skip if length difference is too large (quick filter)
    if (Math.abs(pkg.length - lower.length) > maxDistance) continue
    const dist = levenshtein(lower, pkg)
    if (dist > 0 && dist <= maxDistance) {
      similar.push({ name: pkg, distance: dist })
    }
  }

  // Sort by distance (closest first)
  similar.sort((a, b) => a.distance - b.distance)
  return similar.map(s => s.name)
}

/**
 * Split an install spec ("express", "express@4.18.2", "@scope/pkg@^1") into
 * the package name and the optional version, range or dist-tag after it.
 */
export function parsePackageSpec(spec: string): { name: string; version?: string } {
  const at = spec.indexOf('@', spec.startsWith('@') ? 1 : 0)
  if (at <= 0) return { name: spec }
  const version = spec.slice(at + 1).trim()
  return version ? { name: spec.slice(0, at), version } : { name: spec.slice(0, at) }
}

/**
 * Verify if an npm package exists and check for typosquatting.
 * Lightweight — no audit, just existence + name similarity check.
 */
export async function verify(
  packageName: string,
  options: VerifyOptions = {},
): Promise<VerifyResult> {
  const fetcher = options.fetcher ?? globalThis.fetch
  const { name } = parsePackageSpec(packageName)
  const similarTo = findSimilarPackages(name)
  const possibleTyposquat = similarTo.length > 0

  const pkg = await fetchPackage(name, fetcher)

  if (!pkg) {
    return {
      package: packageName,
      exists: false,
      possibleTyposquat,
      similarTo,
      description: null,
      version: null,
    }
  }

  return {
    package: packageName,
    exists: true,
    possibleTyposquat,
    similarTo,
    description: pkg.description ?? null,
    version: pkg['dist-tags']?.latest ?? null,
  }
}

/**
 * The fixed version of an advisory, as a range people can act on. The npm bulk endpoint often
 * omits `patched_versions` and gives only the vulnerable range ("<4.17.21"): an upper bound means
 * the versions above it are fixed, which is what `npm audit fix` relies on too. Null when unknown.
 */
export function fixedVersion(patched: string | null | undefined, vulnerable: string | null | undefined): string | null {
  const p = patched?.trim()
  if (p && p !== '<0.0.0') return p
  const clauses = (vulnerable ?? '').split('||').map(c => c.trim())
  const last = clauses[clauses.length - 1] ?? ''
  const lt = /<\s*v?(\d+\.\d+\.\d+[^\s,]*)\s*$/.exec(last)
  if (lt && !/<=/.test(last)) return `>=${lt[1]}`
  const le = /<=\s*v?(\d+\.\d+\.\d+[^\s,]*)\s*$/.exec(last)
  return le ? `>${le[1]}` : null
}

const NEW_NAME_DAYS = 90
const FEW_DOWNLOADS = 500

/**
 * Slopsquatting: AI models repeat the same invented names, and people register them.
 * A new name that almost nobody installs is stated as a fact, never as an accusation.
 */
export function unfamiliarName(pkg: Pick<NpmPackageData, 'time'> | null, weeklyDownloads: number, now = Date.now()): string | null {
  const created = Date.parse(pkg?.time?.created ?? '')
  if (Number.isNaN(created) || weeklyDownloads >= FEW_DOWNLOADS) return null
  const days = Math.floor((now - created) / 86_400_000)
  if (days < 0 || days >= NEW_NAME_DAYS) return null
  return `This name was first published ${days === 0 ? 'today' : `${days} day${days === 1 ? '' : 's'} ago`} and has ${weeklyDownloads} weekly downloads. AI assistants sometimes invent package names that others then register: check that this is the package you meant`
}

/**
 * Pre-install guardian: verify existence, check typosquatting, run audit,
 * and return allow/warn/block decision.
 */
export async function guard(
  packageName: string,
  options: GuardOptions = {},
): Promise<GuardResult> {
  const threshold = options.threshold ?? 60
  const targetLicense = options.targetLicense ?? 'MIT'
  const blockMode = options.block ?? false
  const minAgeHours = resolveMinAgeHours(options.minAgeHours)
  const fetcher = options.fetcher ?? globalThis.fetch

  const reasons: string[] = []
  let decision: GuardResult['decision'] = 'allow'

  const { name, version: requested } = parsePackageSpec(packageName)

  // Step 1: Verify existence (hallucination guard)
  const verifyResult = await verify(name, { fetcher })

  if (!verifyResult.exists && (await packageExists(name, fetcher)) === null) {
    // Offline, rate-limited or registry down: not the same as "does not exist". The
    // advisory database is local, so an exact known-malicious version is still caught.
    const offlineIncidents = requested && /^v?\d+\.\d+\.\d+/.test(requested) ? getCompromisedIncidents(name, requested.replace(/^v/, '')) : []
    if (offlineIncidents.length > 0) {
      const incident = offlineIncidents[0]
      return {
        package: packageName,
        decision: 'block',
        exists: true,
        possibleTyposquat: verifyResult.possibleTyposquat,
        similarTo: verifyResult.similarTo,
        score: null,
        reasons: [`KNOWN COMPROMISED: ${incident.description}`, `Incident type: ${incident.type}, date: ${incident.date}`, 'Could not reach the npm registry; the local advisory database matched'],
        auditSummary: null,
      }
    }
    return {
      package: packageName,
      decision: 'warn',
      exists: true, // unknown: never claim a package does not exist without a 404
      possibleTyposquat: verifyResult.possibleTyposquat,
      similarTo: verifyResult.similarTo,
      score: null,
      reasons: ['Could not reach the npm registry, so nothing was checked'],
      auditSummary: null,
    }
  }

  if (!verifyResult.exists) {
    reasons.push('Package does not exist on npm — possible AI hallucination')
    if (verifyResult.possibleTyposquat) {
      reasons.push(`Possible typosquat of: ${verifyResult.similarTo.join(', ')}`)
    }
    return {
      package: packageName,
      decision: 'block',
      exists: false,
      possibleTyposquat: verifyResult.possibleTyposquat,
      similarTo: verifyResult.similarTo,
      score: null,
      reasons,
      auditSummary: null,
    }
  }

  // Step 2: Check advisory database for known compromised packages — block only
  // if the LATEST version (what would actually get installed) falls inside a
  // known-malicious range. Historical incidents on different versions are not
  // grounds to block; see policy `depguard-false-positive-aversion-policy`.
  let targetVersion = verifyResult.version
  if (requested) {
    const pkg = await fetchPackage(name, fetcher)
    const resolved = pkg?.['dist-tags']?.[requested] ?? (pkg?.versions?.[requested] ? requested : null)
    if (resolved || getCompromisedIncidents(name, requested).length > 0) {
      // A malicious version npm already removed is still reported as compromised
      targetVersion = resolved ?? requested
    } else if (/^v?\d+\.\d+\.\d+(?:[-+].*)?$/.test(requested)) {
      // An exact version that is not on npm cannot be installed
      reasons.push(pkg?.time?.[requested]
        ? `Version ${requested} of ${name} was removed from npm and cannot be installed`
        : `Version ${requested} of ${name} was never published on npm: possible AI hallucination`)
      return {
        package: packageName,
        decision: 'block',
        exists: true,
        possibleTyposquat: verifyResult.possibleTyposquat,
        similarTo: verifyResult.similarTo,
        score: null,
        reasons,
        auditSummary: null,
      }
    }
    // A range is checked at the latest version, which is what it usually resolves to
  }
  const matchingIncidents = targetVersion
    ? getCompromisedIncidents(name, targetVersion)
    : []
  if (matchingIncidents.length > 0) {
    const incident = matchingIncidents[0]
    reasons.push(`KNOWN COMPROMISED: ${incident.description}`)
    reasons.push(`Incident type: ${incident.type}, date: ${incident.date}`)
    if (incident.cve) reasons.push(`CVE: ${incident.cve}`)
    return {
      package: packageName,
      decision: 'block',
      exists: true,
      possibleTyposquat: verifyResult.possibleTyposquat,
      similarTo: verifyResult.similarTo,
      score: 0,
      reasons,
      auditSummary: null,
    }
  }

  // Step 3: Typosquatting is decided after the audit, once downloads and age are known:
  // an established package is not a typosquat, whatever its name looks like.

  // Step 3: Quick audit + score
  let scoreResult: number | null = null
  let auditSummary: GuardResult['auditSummary'] = null

  try {
    const [auditReport, scoreReport] = await Promise.all([
      audit(name, targetLicense, fetcher, targetVersion ?? undefined),
      score(name, { targetLicense, fetcher }),
    ])

    scoreResult = scoreReport.total
    auditSummary = {
      vulnerabilities: auditReport.vulnerabilities.total,
      critical: auditReport.vulnerabilities.critical,
      high: auditReport.vulnerabilities.high,
      deprecated: auditReport.deprecated,
      hasInstallScripts: auditReport.hasInstallScripts,
      scriptAnalysisSuspicious: auditReport.scriptAnalysis.suspicious,
      license: auditReport.license,
      weeklyDownloads: auditReport.weeklyDownloads,
    }
    const rank = (sev: string) => sev === 'critical' ? 2 : sev === 'high' ? 1 : 0
    const top = [...auditReport.vulnerabilities.advisories].filter(a => rank(a.severity) > 0).sort((a, b) => rank(b.severity) - rank(a.severity))[0]
    if (top) auditSummary.topVulnerability = { title: top.title, severity: top.severity, url: top.url, patched: fixedVersion(top.patched_versions, top.vulnerable_versions) }
    const sevRank = (sev: string) => sev === 'critical' ? 3 : sev === 'high' ? 2 : 1
    const risk = auditReport.scriptAnalysis.suspicious ? [...auditReport.scriptAnalysis.risks].sort((a, b) => sevRank(b.severity) - sevRank(a.severity))[0] : undefined
    if (risk) auditSummary.scriptRisk = { script: risk.script, description: risk.description }

    if (verifyResult.possibleTyposquat) {
      const created = Date.parse((await fetchPackage(name, fetcher))?.time?.created ?? '')
      const established = auditReport.weeklyDownloads >= ESTABLISHED_WEEKLY_DOWNLOADS && !Number.isNaN(created) && Date.now() - created > 365 * 86_400_000
      if (established) {
        verifyResult.possibleTyposquat = false
        verifyResult.similarTo = []
      } else {
        reasons.push(`Possible typosquat of: ${verifyResult.similarTo.join(', ')}`)
        decision = 'warn'
      }
    }

    const unfamiliar = unfamiliarName(await fetchPackage(name, fetcher), auditReport.weeklyDownloads)
    if (unfamiliar && !isExcludedFromMinAge(name)) {
      reasons.push(unfamiliar)
      decision = 'warn'
    }

    // Decision logic based on audit results
    if (auditReport.vulnerabilities.critical > 0) {
      reasons.push(`${auditReport.vulnerabilities.critical} critical vulnerabilities`)
      decision = 'warn'
    }
    if (auditReport.vulnerabilities.high > 0) {
      reasons.push(`${auditReport.vulnerabilities.high} high severity vulnerabilities`)
      decision = 'warn'
    }
    if (auditReport.deprecated) {
      reasons.push('Package is deprecated')
      decision = 'warn'
    }
    if (auditReport.scriptAnalysis.suspicious) {
      reasons.push('Suspicious install scripts detected')
      decision = 'warn'
    }

    // The empty release npm leaves behind is harmless, but it is not the package anyone wanted.
    // Names npm only reserves (`fs`) stay allowed: malware on record is what makes it a warning.
    if (targetVersion && isSecurityPlaceholder(targetVersion)) {
      const malware = getIncidents(name).length > 0
      reasons.push(`${name}@${targetVersion} is an empty placeholder published by npm, with no code to use.${malware ? ' Earlier versions were malware, and npm removed them.' : ''} Check that this is the name you meant`)
      if (malware) decision = 'warn'
    }

    // Score-based decision (can escalate to block)
    if (scoreResult < threshold - 20) {
      reasons.push(`Score ${scoreResult}/100 is critically below threshold ${threshold}`)
      decision = 'block'
    } else if (scoreResult < threshold) {
      reasons.push(`Score ${scoreResult}/100 is below threshold ${threshold}`)
      if (decision === 'allow') decision = 'warn'
    } else if (reasons.length === 0) {
      reasons.push(`Score ${scoreResult}/100 — safe to install`)
    }
  } catch {
    if (verifyResult.possibleTyposquat) {
      reasons.push(`Possible typosquat of: ${verifyResult.similarTo.join(', ')}`)
      decision = 'warn'
    }
    reasons.push('Could not complete audit — proceeding with caution')
    if (decision === 'allow') decision = 'warn'
  }

  // Step 4: release signals for a recent release (early warning, before any advisory).
  // Facts, not verdicts: a combination of signals warns, nothing here ever blocks.
  let releaseSignalsResult: GuardResult['releaseSignals'] = null
  let warnedBySignalsOnly = false
  if (targetVersion) {
    const pkg = await fetchPackage(name, fetcher)
    const publishedAt = pkg?.time?.[targetVersion]
    if (pkg && publishedAt && Date.now() - Date.parse(publishedAt) < RECENT_RELEASE_DAYS * 86_400_000) {
      releaseSignalsResult = await releaseSignals(pkg, targetVersion, { fetcher })
      if (releaseSignalsResult?.level === 'review') {
        reasons.push(`Unusual release, not confirmed as malicious: ${releaseSignalsResult.signals.map(s => s.fact).join('; ')}. Check the changes before installing, or pin the previous version (${releaseSignalsResult.previous}).`)
        if (decision === 'allow') { decision = 'warn'; warnedBySignalsOnly = true }
      }
    }
  }

  // Step 5: release cooldown. A policy, not a verdict: a release younger than the wait is
  // reported as a fact with the version to pin instead. A release that fixes critical or
  // high vulnerabilities of that version is the safer choice, so the wait does not apply.
  let releaseAgeResult: ReleaseAge | null = null
  if (targetVersion && minAgeHours > 0 && !isExcludedFromMinAge(name)) {
    const pkg = await fetchPackage(name, fetcher)
    releaseAgeResult = pkg ? releaseAge(pkg, targetVersion, minAgeHours) : null
    if (releaseAgeResult?.tooNew) {
      const age = formatAge(releaseAgeResult.ageHours)
      const wait = formatWait(minAgeHours)
      const prev = releaseAgeResult.previous
      if (prev && auditSummary) {
        const prevAudit = await audit(name, targetLicense, fetcher, prev).catch(() => null)
        const fixed = prevAudit
          ? (prevAudit.vulnerabilities.critical + prevAudit.vulnerabilities.high) - (auditSummary.critical + auditSummary.high)
          : 0
        if (fixed > 0) releaseAgeResult.fixesVulnerabilities = fixed
      }
      if (releaseAgeResult.fixesVulnerabilities) {
        reasons.push(`Published ${age} ago, inside the ${wait} wait for new releases, but it fixes ${releaseAgeResult.fixesVulnerabilities} critical or high vulnerabilit${releaseAgeResult.fixesVulnerabilities === 1 ? 'y' : 'ies'} of ${prev}: installing it is the safer choice`)
      } else {
        const idx = reasons.findIndex(r => r.endsWith('safe to install'))
        if (idx !== -1) reasons.splice(idx, 1)
        reasons.push(`Published ${age} ago, inside the ${wait} wait for new releases (most hijacked releases are caught within hours). ${prev ? `Pin ${name}@${prev}, or wait` : 'Wait, or review the changes first'}`)
        if (decision === 'allow') decision = 'warn'
      }
    }
  }

  // Escalate warn to block if --block mode is active. A warning that comes only from
  // release signals is never escalated: only an advisory may block on those grounds.
  // The cooldown is a policy the user chose, so --block applies to it.
  if (blockMode && decision === 'warn' && (!warnedBySignalsOnly || releaseAgeResult?.tooNew && !releaseAgeResult.fixesVulnerabilities)) {
    decision = 'block'
  }

  return {
    package: packageName,
    decision,
    exists: true,
    possibleTyposquat: verifyResult.possibleTyposquat,
    similarTo: verifyResult.similarTo,
    score: scoreResult,
    reasons,
    auditSummary,
    releaseSignals: releaseSignalsResult,
    releaseAge: releaseAgeResult,
    version: targetVersion,
    firstPublished: (await fetchPackage(name, fetcher))?.time?.created ?? null,
  }
}
