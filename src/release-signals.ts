/**
 * Release signals: how a release differs from the package's own history.
 *
 * The same rules run in two places: the private release watch (every new release of
 * popular packages and MCP servers) and `guard`, for a release published recently.
 * Signals are facts ("published without the provenance the previous releases had"),
 * never verdicts. Only an advisory makes depguard call a release malicious.
 *
 * Levels:
 * - none:   nothing unusual, or too little history to compare with.
 * - notice: one unusual fact. Common in honest releases (a maintainer publishing from a
 *           laptop instead of CI), so it never changes a decision.
 * - review: a combination of facts, or obfuscated code injected into readable source
 *           (the chalk/debug 2025 shape). `guard` turns it into `warn`, never `block`.
 *
 * False alarms on 1,078 real releases (8 to 22 Dec 2026), the same ones the rules were adjusted on:
 * 3 notices, 0 reviews. On the 351 releases seen after that, until 28 Dec: 7 notices, 0 reviews.
 */

import { diffRelease } from './code-diff.js'
import type { ExtractLimits } from './code-analysis.js'
import type { FetchFn, NpmPackageData } from './types.js'

const DAY = 86_400_000
/** Releases a new one is compared with. */
const HISTORY = 10
const DORMANT_DAYS = 365

export type SignalId = 'provenance-regression' | 'new-install-script' | 'new-publisher' | 'dormant' | 'new-code' | 'repository-changed'
export type SignalLevel = 'none' | 'notice' | 'review'

export interface ReleaseSignal {
  id: SignalId
  /** Plain-language fact, safe to show to a user. */
  fact: string
  detail?: unknown
}

export interface ReleaseSignals {
  version: string
  /** The release it was compared with (same major line when possible). */
  previous?: string
  publishedAt?: string
  publisher?: string | null
  level: SignalLevel
  signals: ReleaseSignal[]
  note?: string
}

interface VersionMeta {
  repository?: string | { url?: string }
  scripts?: Record<string, string>
  _npmUser?: { name?: string }
  dist?: { attestations?: { url?: string; provenance?: unknown } }
}

const hasProvenance = (m?: VersionMeta) => Boolean(m?.dist?.attestations?.provenance || m?.dist?.attestations?.url)
const installScripts = (m?: VersionMeta) =>
  ['preinstall', 'install', 'postinstall'].filter(k => typeof m?.scripts?.[k] === 'string' && m.scripts[k].trim())
const publisherOf = (m?: VersionMeta) => m?._npmUser?.name ?? null
/** owner/name of the repository a release says it was built from. */
export function repoOf(m?: VersionMeta): string | null {
  const url = typeof m?.repository === 'string' ? m.repository : m?.repository?.url
  if (typeof url !== 'string') return null
  const hit = /(?:^|github\.com[/:]|gitlab\.com[/:]|github:|gitlab:)([\w.-]+\/[\w.-]+?)(?:\.git)?(?:[#/].*)?$/i.exec(url.trim().slice(0, 300))
  return hit ? hit[1].toLowerCase() : null
}
const isPre = (v: string) => v.includes('-')
const lineOf = (v: string) => v.split('.')[0] + (isPre(v) ? '-pre' : '')

export function levelOf(signals: ReleaseSignal[]): SignalLevel {
  // Obfuscated code injected into a readable file is specific enough on its own.
  if (signals.some(s => s.id === 'new-code' && (s.detail as { injected?: unknown[] } | undefined)?.injected?.length)) return 'review'
  const ids = new Set(signals.map(s => s.id))
  const strong = ids.size >= 2 && (ids.has('provenance-regression') || ids.has('new-install-script') || ids.has('new-publisher') || ids.has('new-code'))
  if (strong) return 'review'
  return signals.some(s => s.id !== 'dormant') ? 'notice' : 'none'
}

/** Metadata signals for one release compared with the releases published before it. */
export function metadataSignals(version: string, pkg: Pick<NpmPackageData, 'versions' | 'time'>): ReleaseSignals | null {
  const time = pkg.time ?? {}
  const versions = (pkg.versions ?? {}) as unknown as Record<string, VersionMeta>
  const meta = versions[version]
  if (!meta || !time[version]) return null
  const at = Date.parse(time[version])
  const all = Object.keys(versions)
    .filter(v => v !== version && time[v] && Date.parse(time[v]) < at)
    .sort((a, b) => Date.parse(time[b]) - Date.parse(time[a]))
  // Compare like with like: maintenance branches and nightly prereleases are often
  // published differently from the main line, honestly.
  const sameLine = all.filter(v => lineOf(v) === lineOf(version))
  const sameChannel = all.filter(v => isPre(v) === isPre(version))
  const before = sameLine.length >= 3 ? sameLine : sameChannel.length >= 3 ? sameChannel : all
  const who = publisherOf(meta)
  if (before.length < 3) return { version, publishedAt: time[version], publisher: who, level: 'none', signals: [], note: 'too little history' }

  const recent = before.slice(0, HISTORY)
  const signals: ReleaseSignal[] = []

  const provPrev = recent.slice(0, 5).filter(v => hasProvenance(versions[v])).length
  if (!hasProvenance(meta) && provPrev >= 3) {
    signals.push({ id: 'provenance-regression', fact: `published without npm provenance; ${provPrev} of the previous 5 releases had it` })
  }

  const scripts = installScripts(meta)
  if (scripts.length && recent.every(v => installScripts(versions[v]).length === 0)) {
    signals.push({ id: 'new-install-script', fact: `adds ${scripts.join(', ')} (none in the previous ${recent.length} releases)`, detail: scripts.map(k => meta.scripts?.[k]) })
  }

  const known = new Set(all.map(v => publisherOf(versions[v])).filter(Boolean))
  // A first release by "GitHub Actions" with provenance is a move to trusted publishing.
  const toTrustedPublishing = who === 'GitHub Actions' && hasProvenance(meta)
  if (who && known.size && !known.has(who) && !toTrustedPublishing) {
    signals.push({ id: 'new-publisher', fact: `published by ${who}, who never published this package before` })
  }

  const repo = repoOf(meta)
  const before5 = recent.slice(0, 5).map(v => repoOf(versions[v]))
  if (repo && before5.length >= 3 && before5[0] && before5[0] !== repo && before5.every(r => r === before5[0])) {
    signals.push({ id: 'repository-changed', fact: `says it comes from the repository ${repo}; the previous ${before5.length} releases said ${before5[0]}` })
  }

  const gapDays = (at - Date.parse(time[all[0]])) / DAY
  if (gapDays > DORMANT_DAYS) signals.push({ id: 'dormant', fact: `first release in ${Math.round(gapDays)} days` })

  return { version, previous: before[0], publishedAt: time[version], publisher: who, level: levelOf(signals), signals }
}

/** The `new-code` signal from a release diff: critical findings the previous version never had, or injected obfuscated lines. */
export function codeSignal(diff: Awaited<ReturnType<typeof diffRelease>> | null): ReleaseSignal | null {
  if (!diff || diff.skipped) return null
  // Only critical findings: high ones such as eval or spawning a shell are common in
  // honest new features (a REPL, a CLI); measured on real releases they were all benign.
  const serious = diff.newFindings.filter(f => f.severity === 'critical')
  if (!serious.length && !diff.injectedLines.length) return null
  const parts: string[] = []
  const line = diff.injectedLines[0]
  if (line?.hiddenAfter) parts.push(`code added to ${line.file} after ${line.hiddenAfter} spaces, out of sight to the right`)
  else if (line) parts.push(`a ${line.length}-character obfuscated line added to ${line.file}, which had no long lines before`)
  for (const f of serious.slice(0, 3)) parts.push(`new: ${f.title} (${f.file})`)
  return {
    id: 'new-code',
    fact: parts.join('; '),
    detail: { injected: diff.injectedLines, findings: serious.map(f => ({ title: f.title, file: f.file, evidence: f.evidence })) },
  }
}

export interface ReleaseSignalOptions {
  fetcher?: FetchFn
  /** Also compare the code with the previous release (downloads two tarballs). Default true. */
  diff?: boolean
  limits?: ExtractLimits
}

/** Metadata and code signals for one release. Never throws; returns null when the version is unknown. */
export async function releaseSignals(pkg: NpmPackageData, version: string, options: ReleaseSignalOptions = {}): Promise<ReleaseSignals | null> {
  const result = metadataSignals(version, pkg)
  if (!result || !result.previous || options.diff === false) return result
  try {
    const diff = await diffRelease(pkg.name, result.previous, version, pkg.description ?? '', pkg.keywords ?? [], options.fetcher, options.limits)
    const sig = codeSignal(diff)
    if (sig) {
      result.signals.push(sig)
      result.level = levelOf(result.signals)
    }
  } catch {
    // A failed diff adds nothing: silence is recoverable, a false alarm is not.
  }
  return result
}
