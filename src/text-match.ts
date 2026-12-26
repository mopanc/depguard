/**
 * Matching for text an attacker may have written.
 *
 * A regular expression such as /curl\s.*-o\s.*&&/ tries every way to split the
 * line, so a few thousand characters can keep it busy for minutes. While it
 * runs, depguard cannot answer, and an install hook that does not answer in
 * time lets the install go on. Patterns with more than one open gap are written
 * as a sequence instead: each part is looked for once, after the previous one.
 */

/** What the pattern rules need: the source, for messages, and where it matched. */
export interface Matcher {
  source: string
  test(text: string): boolean
  exec(text: string): { index: number; 0: string } | null
}

/** Matches when every part appears, in order, on the same line. Same result as joining the parts with `.*`. */
export function inOrder(...parts: RegExp[]): Matcher {
  const steps = parts.map(p => new RegExp(p.source, p.flags.replace('g', '') + 'g'))
  const exec = (text: string) => {
    let start = 0
    for (const line of text.split(/[\n\r\u2028\u2029]/)) {
      let at = 0, first = -1
      const found = steps.every(step => {
        step.lastIndex = at
        const m = step.exec(line)
        if (!m) return false
        if (first < 0) first = m.index
        at = m.index + m[0].length
        return true
      })
      if (found) return { index: start + first, 0: line.slice(first, at) }
      start += line.length + 1
    }
    return null
  }
  return { source: parts.map(p => p.source).join('.*'), exec, test: text => exec(text) !== null }
}

/** The host of a URL found in source code, lower case, without user, port or path. */
export function urlHost(url: string): string {
  return (/^https?:\/\/([^/?#\\\s'"`]*)/i.exec(url)?.[1] ?? '').replace(/^.*@/, '').replace(/:\d*$/, '').toLowerCase()
}

/** True when `host` is `domain` or one of its subdomains. */
export function hostIn(host: string, domain: string): boolean {
  return host === domain || host.endsWith('.' + domain)
}
