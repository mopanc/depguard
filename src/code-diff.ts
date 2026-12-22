/**
 * Release diff: what a new version adds compared with the previous one.
 *
 * A hijacked release is usually the previous release plus a payload (chalk/debug in
 * September 2025 appended one obfuscated line to index.js, published from the real
 * account, with no install script). Scanning the new version alone flags many honest
 * packages; asking "what is here now that was not there before?" does not.
 *
 * Precision first:
 * - A pattern counts as new only if it appears nowhere in the previous version, so
 *   renamed or hashed bundle files do not turn old behaviour into new findings.
 * - An injected long line counts only in a file that exists in both versions, is not
 *   a *.min.* file and had no long lines before (minified bundles are excluded).
 *
 * Zero dependencies. Never throws.
 */

import { downloadAndExtract, scanEntries, type ExtractLimits, type TarEntry } from './code-analysis.js'
import type { FetchFn, SecurityFinding } from './types.js'

/** A line this long in a hand-written source file is almost always generated or hidden code. */
const LONG_LINE = 1000

export interface InjectedLine {
  file: string
  /** Characters in the longest new long line. */
  length: number
  /** First characters of that line, for a human to look at. */
  preview: string
}

export interface ReleaseDiff {
  name: string
  from: string
  to: string
  skipped: boolean
  skipReason?: string
  /** Findings whose kind appears nowhere in the previous version. */
  newFindings: SecurityFinding[]
  /** Long lines added to readable source files that existed before. */
  injectedLines: InjectedLine[]
  filesCompared: number
}

function longLines(content: string): string[] {
  return content.split('\n').filter(l => l.length >= LONG_LINE)
}

/**
 * Long lines that look like hidden code rather than text. Prose (tool descriptions,
 * instructions, error messages) is about one character in six a space; obfuscated code
 * like the chalk payload is almost none. Embedded data (base64, data: URIs) is left to
 * the decode-and-eval pattern rule, which catches it when it is actually run.
 */
export function looksObfuscated(line: string): boolean {
  const spaces = (line.match(/\s/g) ?? []).length
  if (spaces / line.length >= 0.05) return false
  const longestBlob = Math.max(0, ...(line.match(/[A-Za-z0-9+/=]{200,}/g) ?? []).map(m => m.length))
  return longestBlob / line.length < 0.8
}

/**
 * Third-party code bundled inside a package (a vendored node_modules folder) changes
 * whenever the author updates a dependency. Its findings belong to those dependencies,
 * which the watch checks on their own, so they are left out of the diff.
 */
const isVendored = (file: string) => file.includes('node_modules/')

export function diffEntries(before: TarEntry[], after: TarEntry[], description = '', keywords: string[] = []): Pick<ReleaseDiff, 'newFindings' | 'injectedLines' | 'filesCompared'> {
  before = before.filter(e => !isVendored(e.filename))
  after = after.filter(e => !isVendored(e.filename))
  const oldTitles = new Set(scanEntries(before, description, keywords).map(f => f.title))
  const newFindings = scanEntries(after, description, keywords).filter(f => !oldTitles.has(f.title))

  const previous = new Map(before.map(e => [e.filename, e.content]))
  const injectedLines: InjectedLine[] = []
  let filesCompared = 0
  for (const entry of after) {
    const old = previous.get(entry.filename)
    if (old === undefined) continue
    filesCompared++
    if (entry.filename.includes('.min.') || old === entry.content) continue
    if (longLines(old).length > 0) continue
    const added = longLines(entry.content).filter(looksObfuscated)
    if (added.length === 0) continue
    const longest = added.reduce((a, b) => (b.length > a.length ? b : a))
    injectedLines.push({ file: entry.filename, length: longest.length, preview: longest.trim().slice(0, 120) })
  }
  return { newFindings, injectedLines, filesCompared }
}

/** Download both versions and report what the newer one adds. */
export async function diffRelease(
  name: string,
  from: string,
  to: string,
  description = '',
  keywords: string[] = [],
  fetcher: FetchFn = globalThis.fetch,
  limits: ExtractLimits = {},
): Promise<ReleaseDiff> {
  const [a, b] = await Promise.all([downloadAndExtract(name, from, fetcher, limits), downloadAndExtract(name, to, fetcher, limits)])
  const skip = a.skipped ? a : b.skipped ? b : null
  if (skip) return { name, from, to, skipped: true, skipReason: skip.skipReason, newFindings: [], injectedLines: [], filesCompared: 0 }
  return { name, from, to, skipped: false, ...diffEntries(a.entries, b.entries, description, keywords) }
}
