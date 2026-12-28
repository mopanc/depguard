/**
 * Release cooldown: how old a release is, and whether it is inside the wait for new releases.
 *
 * Most hijacked npm releases (chalk/debug, nx, Shai-Hulud) were caught and pulled within
 * hours. Waiting a day before installing a brand-new release avoids that window, including
 * for attacks nobody knows about yet. npm (`min-release-age`), pnpm (`minimumReleaseAge`)
 * and yarn (`npmMinimalAgeGate`) can do this too, but it is off by default and AI agents run
 * `npm install pkg@latest` without it.
 *
 * This is a policy, not a verdict: a new release is reported as a fact ("published 3 hours
 * ago"), never as suspicious, together with the newest older version to pin instead.
 */

import type { NpmPackageData } from './types.js'

/**
 * Default wait, in hours. Of 26 hijacked releases SafeDep looked at in 2026, 18 had been identified
 * as malicious after 6 hours, 22 after 24 and 23 after 48; one took 25 days. So the wait lowers the
 * risk and does not remove it. https://safedep.io/blog/npm-malware-window-databricks-5400-packages
 * Over 30 days on the 173 popular packages depguard watches, the latest release was inside a
 * 24-hour wait 4.3% of the time (about 1 install in 23; 72 hours: about 1 in 10).
 */
export const DEFAULT_MIN_AGE_HOURS = 24

export interface ReleaseAge {
  version: string
  publishedAt: string
  ageHours: number
  minAgeHours: number
  /** Published less than `minAgeHours` ago. */
  tooNew: boolean
  /** The newest stable, non-deprecated version older than the wait, preferring the same major. */
  previous: string | null
  /**
   * Critical and high vulnerabilities in `previous` that this release no longer has. When set,
   * installing the new release is the safer choice and the wait does not apply.
   */
  fixesVulnerabilities?: number
}

/** "24", "24h", "90m", "3d" or "0" (off). Returns hours, or null when the value cannot be read. */
export function parseMinAge(value: string | number | undefined | null): number | null {
  if (value === undefined || value === null || value === '') return null
  if (typeof value === 'number') return Number.isFinite(value) && value >= 0 ? value : null
  const m = /^(\d+(?:\.\d+)?)\s*([mhd]?)$/i.exec(value.trim())
  if (!m) return null
  const n = parseFloat(m[1])
  const unit = m[2].toLowerCase()
  return unit === 'm' ? n / 60 : unit === 'd' ? n * 24 : n
}

/** The wait to apply: the explicit option, then DEPGUARD_MIN_AGE, then the default. */
export function resolveMinAgeHours(option?: number, env: NodeJS.ProcessEnv = process.env): number {
  const fromOption = parseMinAge(option)
  if (fromOption !== null) return fromOption
  const fromEnv = parseMinAge(env.DEPGUARD_MIN_AGE)
  return fromEnv ?? DEFAULT_MIN_AGE_HOURS
}

/**
 * Packages exempt from the wait, from DEPGUARD_MIN_AGE_EXCLUDE: a comma-separated list of
 * names or scopes (`my-lib,@my-org/*`), typically the packages you publish yourself.
 */
export function isExcludedFromMinAge(name: string, env: NodeJS.ProcessEnv = process.env): boolean {
  const list = (env.DEPGUARD_MIN_AGE_EXCLUDE ?? '').split(',').map(s => s.trim()).filter(Boolean)
  return list.some(entry => entry.endsWith('/*') ? name.startsWith(entry.slice(0, -1)) : entry === name)
}

function triple(v: string): [number, number, number] | null {
  const m = /^(\d+)\.(\d+)\.(\d+)$/.exec(v)
  return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null
}

function newer(a: [number, number, number], b: [number, number, number]): boolean {
  return a[0] !== b[0] ? a[0] > b[0] : a[1] !== b[1] ? a[1] > b[1] : a[2] > b[2]
}

/** Age of `version` and, when it is too new, the version to pin instead. Null when npm has no publish time. */
export function releaseAge(pkg: NpmPackageData, version: string, minAgeHours: number, now = Date.now()): ReleaseAge | null {
  const publishedAt = pkg.time?.[version]
  const published = publishedAt ? Date.parse(publishedAt) : NaN
  if (!publishedAt || Number.isNaN(published)) return null
  const ageHours = Math.max(0, (now - published) / 3_600_000)
  const tooNew = minAgeHours > 0 && ageHours < minAgeHours

  let previous: string | null = null
  if (tooNew) {
    const cutoff = now - minAgeHours * 3_600_000
    const target = triple(version)
    let best: [number, number, number] | null = null
    let bestSameMajor: [number, number, number] | null = null
    for (const v of Object.keys(pkg.versions ?? {})) {
      if (v === version) continue
      const t = triple(v) // stable releases only: no pre-release or build tags
      const at = Date.parse(pkg.time?.[v] ?? '')
      if (!t || Number.isNaN(at) || at > cutoff || pkg.versions[v]?.deprecated) continue
      if (!best || newer(t, best)) best = t
      if (target && t[0] === target[0] && (!bestSameMajor || newer(t, bestSameMajor))) bestSameMajor = t
    }
    const pick = bestSameMajor ?? best
    previous = pick ? pick.join('.') : null
  }

  return { version, publishedAt, ageHours, minAgeHours, tooNew, previous }
}

/** "45 minutes", "3 hours", "2 days". */
export function formatAge(hours: number): string {
  if (hours < 1) {
    const m = Math.max(1, Math.round(hours * 60))
    return `${m} minute${m === 1 ? '' : 's'}`
  }
  if (hours < 48) {
    const h = Math.round(hours)
    return `${h} hour${h === 1 ? '' : 's'}`
  }
  const d = Math.round(hours / 24)
  return `${d} days`
}

/** The wait as an adjective: "24-hour", "3-day", "90-minute". */
export function formatWait(hours: number): string {
  if (hours >= 48 && hours % 24 === 0) return `${hours / 24}-day`
  if (hours < 1) return `${Math.max(1, Math.round(hours * 60))}-minute`
  return `${Math.round(hours)}-hour`
}
