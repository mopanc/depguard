/**
 * Minimal semver range checker — zero dependencies.
 * Supports common version range patterns from GitHub advisories:
 *   "< 4.0.0", ">= 1.0.0, < 2.0.0", "<= 3.5.0", "= 1.2.3"
 *   ">= 1.0.0, < 2.0.0 || >= 3.0.0, < 3.5.0" (OR clauses)
 *
 * Does NOT support: ~, ^, *, x, pre-release comparison, build metadata.
 * This is intentional — advisory ranges use simple comparators.
 * Unknown ranges are treated as vulnerable (safe default).
 */

interface SemVer {
  major: number
  minor: number
  patch: number
  /** What follows the hyphen: 'beta.1' in 1.2.3-beta.1. Empty for a release. */
  pre: string
}

function parse(version: string): SemVer | null {
  // Strip leading 'v' and any pre-release/build suffix
  const [full] = version.trim().replace(/^v/, '').split('+')
  const dash = full.indexOf('-')
  const clean = (dash < 0 ? full : full.slice(0, dash)).trim()
  const pre = dash < 0 ? '' : full.slice(dash + 1).trim()
  const parts = clean.split('.')
  if (parts.length < 2) return null

  const major = parseInt(parts[0], 10)
  const minor = parseInt(parts[1], 10)
  const patch = parts.length >= 3 ? parseInt(parts[2], 10) : 0

  if (isNaN(major) || isNaN(minor) || isNaN(patch)) return null
  return { major, minor, patch, pre }
}

function compare(a: SemVer, b: SemVer): number {
  if (a.major !== b.major) return a.major - b.major
  if (a.minor !== b.minor) return a.minor - b.minor
  return a.patch - b.patch
}

/** Prerelease order from the semver specification. A release comes after its prereleases. */
function comparePre(a: string, b: string): number {
  if (a === b) return 0
  if (!a || !b) return a ? -1 : 1
  const x = a.split('.'), y = b.split('.')
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    if (x[i] === undefined) return -1
    if (y[i] === undefined) return 1
    if (x[i] === y[i]) continue
    const nx = /^\d+$/.test(x[i]), ny = /^\d+$/.test(y[i])
    if (nx && ny) return Number(x[i]) - Number(y[i])
    if (nx !== ny) return nx ? -1 : 1
    return x[i] < y[i] ? -1 : 1
  }
  return 0
}

function matchComparator(version: SemVer, op: string, target: SemVer): boolean {
  // 1.2.3-beta.1 and 1.2.3 are different releases: an exact match needs both parts.
  const same = compare(version, target) === 0
  if (op === '=') return same && version.pre === target.pre
  // Prerelease order matters only next to a bound that names one.
  const cmp = same && target.pre ? comparePre(version.pre, target.pre) : compare(version, target)
  switch (op) {
    case '<': return cmp < 0
    case '<=': return cmp <= 0
    case '>': return cmp > 0
    case '>=': return cmp >= 0
    default: return false
  }
}

/**
 * Strict, FP-averse range membership check — used for malware/compromised
 * package matching where false positives are worse than misses.
 *
 * Differences from satisfiesRange (which is recall-biased for CVE matching):
 *   - "all", "*", "", ">= 0" → matches any parseable version
 *   - exact-version list ("1.2.3,1.2.4") fully supported
 *   - unparseable input → returns false (FP-averse default)
 *
 * See policy `depguard-false-positive-aversion-policy`.
 */
export function matchesCompromisedRange(version: string, range: string): boolean {
  if (!version) return false
  const ver = parse(version)
  if (!ver) return false  // FP-averse: unparseable version → don't flag

  const r = (range ?? '').trim()
  if (r === '' || r === 'all' || r === '*' || r === '>= 0' || r === '>=0') {
    return true  // universal-match sentinels
  }

  // Special case: comma-separated list of exact versions with NO operators
  // (e.g., the curated "0.7.29,0.8.0,1.0.0" ua-parser-js incident format).
  // Treat each as a standalone exact-match OR clause.
  if (/^[\dv][\d.\-+a-zA-Z]*(?:\s*,\s*[\dv][\d.\-+a-zA-Z]*)+$/.test(r)) {
    const exacts = r.split(',').map(s => s.trim())
    return exacts.some(e => {
      const t = parse(e)
      return t !== null && matchComparator(ver, '=', t)
    })
  }

  const orClauses = r.split('||').map(s => s.trim()).filter(Boolean)
  for (const clause of orClauses) {
    if (matchesCompromisedAndClause(ver, clause)) return true
  }
  return false
}

function matchesCompromisedAndClause(ver: SemVer, clause: string): boolean {
  const parts = clause.split(',').map(s => s.trim()).filter(Boolean)
  if (parts.length === 0) return false

  let usableComparators = 0
  for (const part of parts) {
    const m = part.match(/^(>=|<=|>|<|=)\s*(.+)$/)
    if (m) {
      const target = parse(m[2])
      if (!target) return false  // FP-averse: unparseable target → don't flag
      if (!matchComparator(ver, m[1], target)) return false
      usableComparators++
      continue
    }
    // No operator → treat as exact version match
    const target = parse(part)
    if (!target) return false  // FP-averse
    if (!matchComparator(ver, '=', target)) return false
    usableComparators++
  }
  return usableComparators > 0  // FP-averse: empty clause → don't flag
}

/**
 * Check if a version satisfies a vulnerability range string.
 * Returns true if the version IS vulnerable (falls within the range).
 *
 * Accepts GitHub advisory syntax (">= 1.0.0, < 2.0.0") and npm advisory
 * syntax (">=1.0.0 <2.0.0"), OR clauses ("||") and bare exact versions.
 *
 * FP-averse (policy `depguard-false-positive-aversion-policy`, rule 6): an
 * unparseable version, or a clause containing any token we cannot evaluate
 * (^, ~, x-ranges, hyphen ranges), does not match. A silent miss is
 * recoverable; a false "vulnerable" teaches users to ignore depguard.
 *
 * Examples:
 *   satisfiesRange("4.17.21", "< 4.17.20")  → false (not vulnerable)
 *   satisfiesRange("4.17.19", "< 4.17.20")  → true  (vulnerable)
 *   satisfiesRange("1.5.0", ">= 1.0.0, < 2.0.0") → true (vulnerable)
 */
export function satisfiesRange(version: string, range: string): boolean {
  const ver = parse(version)
  if (!ver) return false

  const r = (range ?? '').trim()
  if (r === '' || r === '*') return true

  return r.split('||').map(s => s.trim()).filter(Boolean).some(clause => satisfiesAndClause(ver, clause))
}

/**
 * Check if a version satisfies ALL comparators in an AND clause.
 * Comparators are separated by commas and/or whitespace: ">= 1.0.0, < 2.0.0"
 * or ">=1.0.0 <2.0.0". Any token that is not a plain comparator or exact
 * version makes the whole clause non-matching.
 */
function satisfiesAndClause(ver: SemVer, clause: string): boolean {
  // Glue "op version" pairs so whitespace can act as a separator
  const tokens = clause.replace(/(>=|<=|>|<|=)\s+/g, '$1').split(/[\s,]+/).filter(Boolean)
  if (tokens.length === 0) return false

  for (const token of tokens) {
    const m = token.match(/^(>=|<=|>|<|=)?(v?\d+(?:\.\d+){1,2}(?:[-+][0-9A-Za-z.-]+)?)$/)
    if (!m) return false
    const target = parse(m[2])
    if (!target) return false
    if (!matchComparator(ver, m[1] ?? '=', target)) return false
  }
  return true
}
