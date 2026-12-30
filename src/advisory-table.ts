/**
 * The malware list, kept as sorted lines of text and searched in place.
 *
 * An MCP server lives as long as the agent session, one per session. Turning 117,000 packages
 * into objects cost each of them hundreds of MiB; the same data as bytes is about the size of
 * the file, and a lookup reads only the few lines a binary search passes through.
 *
 * Each line: package name, tab, compact entry as JSON. Sorted by the bytes of the name.
 * The packed file starts with one more line that says what follows, so a cut file is refused.
 */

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

export class AdvisoryTable {
  private constructor(private readonly lines: Buffer, readonly size: number) {}

  static from(packages: Record<string, unknown>): AdvisoryTable {
    const rows = Object.keys(packages).map(name => {
      if (/[\t\n]/.test(name)) throw new Error(`Not a package name: ${JSON.stringify(name)}`)
      return { key: Buffer.from(name), name }
    })
    rows.sort((a, b) => Buffer.compare(a.key, b.key))
    return new AdvisoryTable(Buffer.from(rows.map(r => `${r.name}\t${JSON.stringify(packages[r.name])}\n`).join('')), rows.length)
  }

  /** Reads what `pack` wrote. Throws when it is not whole: a shorter list would read as clean. */
  static unpack(file: Buffer): { table: AdvisoryTable; version: string } {
    const end = file.indexOf(NEWLINE)
    const header = JSON.parse(file.toString('utf8', 0, end)) as PackedHeader
    const lines = file.subarray(end + 1)
    if (header.format !== 1 || lines.length !== header.bytes || !(header.size > 0)) throw new Error('The malware list is damaged')
    return { table: new AdvisoryTable(lines, header.size), version: header.version }
  }

  pack(version: string): Buffer {
    const header: PackedHeader = { format: 1, version, size: this.size, bytes: this.lines.length }
    return Buffer.concat([Buffer.from(`${JSON.stringify(header)}\n`), this.lines])
  }

  /** The entry of a package, or undefined when it is not in the list. */
  get(name: string): unknown {
    const at = this.find(name)
    if (at < 0) return undefined
    return JSON.parse(this.lines.toString('utf8', this.lines.indexOf(TAB, at) + 1, this.lines.indexOf(NEWLINE, at)))
  }

  has(name: string): boolean {
    return this.find(name) >= 0
  }

  *names(): Generator<string> {
    for (let at = 0; at < this.lines.length; at = this.lines.indexOf(NEWLINE, at) + 1) yield this.lines.toString('utf8', at, this.lines.indexOf(TAB, at))
  }

  /** Where the line of a package starts, or -1. */
  private find(name: string): number {
    const key = Buffer.from(name)
    let low = 0, high = this.lines.length
    while (low < high) {
      const middle = (low + high) >>> 1
      const start = middle === 0 ? 0 : this.lines.lastIndexOf(NEWLINE, middle - 1) + 1
      const order = this.lines.compare(key, 0, key.length, start, this.lines.indexOf(TAB, start))
      if (order === 0) return start
      if (order < 0) low = this.lines.indexOf(NEWLINE, start) + 1
      else high = start
    }
    return -1
  }
}
