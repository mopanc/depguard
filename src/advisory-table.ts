/**
 * The malware list, kept as sorted lines of text and searched in place.
 *
 * An MCP server lives as long as the agent session, one per session. Turning 117,000 packages
 * into objects cost each of them hundreds of MiB. The list stays in its file: a lookup reads only
 * the few lines a binary search passes through, and the system keeps those pages once for
 * every process that reads them.
 *
 * Each line: package name, tab, compact entry as JSON. Sorted by the bytes of the name.
 * The packed file starts with one more line that says what follows, so a cut file is refused.
 */

import { closeSync, fstatSync, openSync, readSync } from 'node:fs'

export interface PackedHeader {
  format: 1
  version: string
  /** Number of packages. */
  size: number
  /** Bytes after this line. */
  bytes: number
}

const NEWLINE = 10
const TAB = 9
/** Bytes read at a time around a position. Most lines are shorter. */
const WINDOW = 512

/** The lines, in memory or in a file. */
interface Lines {
  length: number
  read(from: number, to: number): Buffer
}

const inMemory = (lines: Buffer): Lines => ({ length: lines.length, read: (from, to) => lines.subarray(from, to) })

const inFile = (fd: number, start: number, length: number): Lines => ({
  length,
  read(from, to) {
    const out = Buffer.allocUnsafe(Math.min(to, length) - from)
    let done = 0
    while (done < out.length) {
      const n = readSync(fd, out, done, out.length - done, start + from + done)
      // Never "not in the list": that would read as clean
      if (n === 0) throw new Error('The malware list was cut while in use')
      done += n
    }
    return out
  },
})

function readHeader(text: string, bytes: number): PackedHeader {
  const header = JSON.parse(text) as PackedHeader
  if (header.format !== 1 || bytes !== header.bytes || !(header.size > 0)) throw new Error('The malware list is damaged')
  return header
}

export class AdvisoryTable {
  private constructor(private readonly lines: Lines, readonly size: number) {}

  static from(packages: Record<string, unknown>): AdvisoryTable {
    const rows = Object.keys(packages).map(name => {
      if (/[\t\n]/.test(name)) throw new Error(`Not a package name: ${JSON.stringify(name)}`)
      return { key: Buffer.from(name), name }
    })
    rows.sort((a, b) => Buffer.compare(a.key, b.key))
    return new AdvisoryTable(inMemory(Buffer.from(rows.map(r => `${r.name}\t${JSON.stringify(packages[r.name])}\n`).join(''))), rows.length)
  }

  /** Reads what `pack` wrote. Throws when it is not whole: a shorter list would read as clean. */
  static unpack(file: Buffer): { table: AdvisoryTable; version: string } {
    const end = file.indexOf(NEWLINE)
    const lines = file.subarray(end + 1)
    const header = readHeader(file.toString('utf8', 0, end), lines.length)
    return { table: new AdvisoryTable(inMemory(lines), header.size), version: header.version }
  }

  /** The same, for a file that stays on disk. It is kept open, so replacing it does not change an answer. */
  static open(path: string): { table: AdvisoryTable; version: string } {
    const fd = openSync(path, 'r')
    try {
      const first = Buffer.alloc(WINDOW)
      const end = first.subarray(0, readSync(fd, first, 0, WINDOW, 0)).indexOf(NEWLINE)
      const bytes = fstatSync(fd).size - end - 1
      const header = readHeader(first.toString('utf8', 0, end), bytes)
      return { table: new AdvisoryTable(inFile(fd, end + 1, bytes), header.size), version: header.version }
    } catch (err) {
      closeSync(fd)
      throw err
    }
  }

  pack(version: string): Buffer {
    const header: PackedHeader = { format: 1, version, size: this.size, bytes: this.lines.length }
    return Buffer.concat([Buffer.from(`${JSON.stringify(header)}\n`), this.lines.read(0, this.lines.length)])
  }

  /** The entry of a package, or undefined when it is not in the list. */
  get(name: string): unknown {
    const line = this.find(name)
    return line && JSON.parse(line.subarray(line.indexOf(TAB) + 1).toString('utf8'))
  }

  has(name: string): boolean {
    return this.find(name) !== undefined
  }

  *names(): Generator<string> {
    for (let at = 0; at < this.lines.length;) {
      const line = this.lineFrom(at)
      yield line.toString('utf8', 0, line.indexOf(TAB))
      at += line.length + 1
    }
  }

  /** The line of a package. */
  private find(name: string): Buffer | undefined {
    const key = Buffer.from(name)
    let low = 0, high = this.lines.length
    while (low < high) {
      const start = this.lineStart((low + high) >>> 1)
      const line = this.lineFrom(start)
      const order = Buffer.compare(line.subarray(0, line.indexOf(TAB)), key)
      if (order === 0) return line
      if (order < 0) low = start + line.length + 1
      else high = start
    }
    return undefined
  }

  /** Where the line around a position starts. */
  private lineStart(at: number): number {
    for (let to = at; to > 0;) {
      const from = Math.max(0, to - WINDOW)
      const found = this.lines.read(from, to).lastIndexOf(NEWLINE)
      if (found >= 0) return from + found + 1
      to = from
    }
    return 0
  }

  /** The line that starts at a position, without its end. */
  private lineFrom(start: number): Buffer {
    for (let size = WINDOW; ; size *= 4) {
      const part = this.lines.read(start, Math.min(start + size, this.lines.length))
      const end = part.indexOf(NEWLINE)
      if (end >= 0) return part.subarray(0, end)
      if (start + size >= this.lines.length) throw new Error('The malware list is damaged')
    }
  }
}
