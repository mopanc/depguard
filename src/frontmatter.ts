/**
 * The settings at the top of a Markdown file, between two "---" lines.
 *
 * Only the YAML that agent files use is read: maps, lists, quoted and block text, and the
 * short [a, b] and {a: b} forms. Every value is text. Anything else (anchors, tags, tabs)
 * is reported as unreadable, so a caller can say so instead of taking it as harmless.
 */

export type Yaml = string | null | Yaml[] | { [key: string]: Yaml }
export const UNREADABLE = Symbol('unreadable')

interface Line { indent: number; text: string }

const ESCAPES: Record<string, string> = { n: '\n', t: '\t', r: '\r', '0': '\0', e: '\x1b' }
const unquote = (s: string): string => s[0] === "'"
  ? s.slice(1, -1).replace(/''/g, "'")
  : s.slice(1, -1).replace(/\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|(.))/g, (_, x, u, c) => (x || u ? String.fromCharCode(parseInt(x ?? u, 16)) : ESCAPES[c] ?? c))

/** Index just after the closing quote of a text that starts with one, or -1. */
function quoteEnd(s: string, from = 0): number {
  const q = s[from]
  for (let i = from + 1; i < s.length; i++) {
    if (q === '"' && s[i] === '\\') i++
    else if (s[i] === q) {
      if (q === "'" && s[i + 1] === "'") i++
      else return i + 1
    }
  }
  return -1
}

/** Splits "key: value". Null when the line has no key. */
function keyOf(text: string): { key: string; rest: string } | null {
  let end: number
  if (text[0] === '"' || text[0] === "'") {
    end = quoteEnd(text)
    if (end < 0) return null
    while (text[end] === ' ') end++
    if (text[end] !== ':' || (end + 1 < text.length && !' \t'.includes(text[end + 1]))) return null
  } else {
    if ('[{|>#'.includes(text[0])) return null
    end = text.search(/:[ \t]/)
    if (end < 0) { if (!text.endsWith(':')) return null; end = text.length - 1 }
  }
  const raw = text.slice(0, end).trim()
  return { key: raw[0] === '"' || raw[0] === "'" ? unquote(raw) : raw, rest: text.slice(end + 1).trim() }
}

const uncomment = (s: string): string => { const i = s.search(/\s#/); return (i < 0 ? s : s.slice(0, i)).trim() }

class Flow {
  i = 0
  constructor(readonly s: string) {}
  skip(): void { while (this.s[this.i] === ' ') this.i++ }
  value(): Yaml {
    this.skip()
    const c = this.s[this.i]
    if (c === '[') {
      const list: Yaml[] = []
      for (this.i++; ; ) {
        this.skip()
        if (this.s[this.i] === ']') { this.i++; return list }
        list.push(this.value())
        this.comma(']')
      }
    }
    if (c === '{') {
      const map: { [key: string]: Yaml } = Object.create(null)
      for (this.i++; ; ) {
        this.skip()
        if (this.s[this.i] === '}') { this.i++; return map }
        const key = this.scalar(true)
        this.skip()
        if (this.s[this.i] === ':') { this.i++; map[key] = this.value() } else map[key] = null
        this.comma('}')
      }
    }
    return this.scalar(false)
  }
  comma(close: string): void {
    this.skip()
    if (this.s[this.i] === ',') this.i++
    else if (this.s[this.i] !== close) throw new Error('flow')
  }
  scalar(key: boolean): string {
    const from = this.i, c = this.s[from]
    if (c === '"' || c === "'") {
      this.i = quoteEnd(this.s, from)
      if (this.i < 0) throw new Error('quote')
      return unquote(this.s.slice(from, this.i))
    }
    if (c === undefined || '&*!'.includes(c)) throw new Error('unsupported')
    while (this.i < this.s.length && !',]}'.includes(this.s[this.i]) && !(this.s[this.i] === ':' && (key || this.s[this.i + 1] === ' '))) this.i++
    return this.s.slice(from, this.i).trim()
  }
}

/** Follows open brackets and quotes from one line to the next. */
function count(text: string, state: { depth: number; quote: string }): void {
  for (let i = 0; i < text.length; i++) {
    const c = text[i]
    if (state.quote) {
      if (c === '\\' && state.quote === '"') i++
      else if (c === state.quote) state.quote = ''
    } else if ((c === '"' || c === "'") && (i === 0 || ' ,[{:'.includes(text[i - 1]))) state.quote = c
    else if (c === '[' || c === '{') state.depth++
    else if (c === ']' || c === '}') state.depth--
  }
}

class Block {
  i = 0
  constructor(readonly lines: Line[]) {}

  peek(): Line | undefined {
    while (this.i < this.lines.length && (!this.lines[this.i].text || this.lines[this.i].text[0] === '#')) this.i++
    const line = this.lines[this.i]
    if (line?.text[0] === '\t') throw new Error('tab')
    return line
  }

  node(): Yaml {
    const line = this.peek()
    if (!line) return null
    if (line.text === '-' || line.text.startsWith('- ')) return this.list(line.indent)
    if (keyOf(line.text)) return this.map(line.indent)
    return this.inline(line.text, line.indent - 1)
  }

  list(indent: number): Yaml[] {
    const out: Yaml[] = []
    for (let line = this.peek(); line?.indent === indent && (line.text === '-' || line.text.startsWith('- ')); line = this.peek()) {
      const rest = line.text.slice(1).trimStart()
      if (!rest || rest[0] === '#') {
        this.i++
        const next = this.peek()
        out.push(next && next.indent > indent ? this.node() : null)
      } else if ('|>'.includes(rest[0])) out.push(this.inline(rest, indent))
      else {
        this.lines[this.i] = { indent: indent + line.text.length - rest.length, text: rest }
        out.push(this.node())
      }
    }
    return out
  }

  map(indent: number): Yaml {
    const out: { [key: string]: Yaml } = Object.create(null)
    for (let line = this.peek(); line?.indent === indent; line = this.peek()) {
      const kv = keyOf(line.text)
      if (!kv || line.text.startsWith('? ')) throw new Error('key')
      if (kv.rest && kv.rest[0] !== '#') { out[kv.key] = this.inline(kv.rest, indent); continue }
      this.i++
      const next = this.peek()
      out[kv.key] = next && (next.indent > indent || (next.indent === indent && next.text.startsWith('-'))) ? this.node() : null
    }
    const after = this.peek()
    if (after && after.indent > indent) throw new Error('indent')
    return out
  }

  /** A value that starts on the current line and may go on below, further in than its parent. */
  inline(start: string, parent: number): Yaml {
    this.i++
    const c = start[0]
    if ('&*!'.includes(c)) throw new Error('unsupported')
    if (c === '|' || c === '>') {
      const body: string[] = []
      while (this.i < this.lines.length && (!this.lines[this.i].text || this.lines[this.i].indent > parent)) body.push(this.lines[this.i++].text)
      return body.join(c === '|' ? '\n' : ' ').trim()
    }
    const parts = [start]
    if (c === '"' || c === "'") {
      let end = quoteEnd(start)
      while (end < 0 && this.i < this.lines.length) {
        parts.push(this.lines[this.i++].text)
        if (parts[parts.length - 1].includes(c)) end = quoteEnd(parts.join(' '))
      }
      if (end < 0) throw new Error('quote')
      return unquote(parts.join(' ').slice(0, end))
    }
    if (c === '[' || c === '{') {
      // Brackets decide where it ends, not how far in the lines are.
      const state = { depth: 0, quote: '' }
      count(start, state)
      while ((state.depth > 0 || state.quote) && this.i < this.lines.length) {
        const text = this.lines[this.i++].text
        if (!state.quote && text[0] === '#') continue
        parts.push(text)
        count(text, state)
      }
      return new Flow(parts.join(' ')).value()
    }
    while (this.i < this.lines.length && this.lines[this.i].text && this.lines[this.i].indent > parent) parts.push(this.lines[this.i++].text)
    return parts.map(uncomment).join(' ').trim()
  }
}

/**
 * The top-level settings named in `keys`. Each is read alone, so a loose sentence in a
 * description, which is common and not valid YAML, does not hide the rest.
 */
export function frontmatter(source: string, keys: string[]): Map<string, Yaml | typeof UNREADABLE> {
  const found = new Map<string, Yaml | typeof UNREADABLE>()
  const raw = source.replace(/^\uFEFF/, '').split(/\r\n|\n|\r/)
  if (raw[0].trimEnd() !== '---') return found
  const end = raw.findIndex((l, i) => i > 0 && l.trimEnd() === '---')
  if (end < 0) return found
  const lines: Line[] = raw.slice(1, end).map(l => { const text = l.replace(/^ +/, ''); return { indent: l.length - text.length, text: text.trimEnd() } })
  const first = lines.find(l => l.text && l.text[0] !== '#')
  if (!first) return found

  if (first.text[0] === '{') {
    let all: Yaml | typeof UNREADABLE
    try { all = new Block(lines).node() } catch { all = UNREADABLE }
    for (const key of keys) {
      if (all === UNREADABLE) found.set(key, UNREADABLE)
      else if (all && typeof all === 'object' && !Array.isArray(all) && key in all) found.set(key, all[key])
    }
    return found
  }
  // Ways to set a key without writing it as one: a tag or an anchor over everything, "? key", or "<<" to merge.
  const indirect = '&*!'.includes(first.text[0]) || lines.some(l => l.indent === first.indent && /^(?:\?(?:\s|$)|["']?<<["']?\s*:)/.test(l.text))
  if (indirect) {
    for (const key of keys) found.set(key, UNREADABLE)
    return found
  }
  for (let i = 0; i < lines.length; i++) {
    if (lines[i].indent !== first.indent) continue
    const kv = keyOf(lines[i].text)
    if (!kv || !keys.includes(kv.key)) continue
    // Written twice: which one counts depends on who reads it.
    if (found.has(kv.key)) { found.set(kv.key, UNREADABLE); continue }
    let stop = i + 1
    while (stop < lines.length && (!lines[stop].text || lines[stop].indent > first.indent || /^(?:-(?: |$)|[\]}#\t])/.test(lines[stop].text))) stop++
    try {
      const value = new Block(lines.slice(i, stop)).map(first.indent)
      found.set(kv.key, (value as { [key: string]: Yaml })[kv.key])
    } catch { found.set(kv.key, UNREADABLE) }
  }
  return found
}
