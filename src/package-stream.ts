/**
 * Reads npm's answer about a package while it arrives, one version at a time.
 *
 * The answer for prisma is 42 MB, and holding it whole, as text and then as objects, was what made
 * a check take hundreds of MiB. Here only brackets and quotes are followed by hand, to find where
 * each part ends. Every part is then read by JSON.parse, so what a value means is never our guess.
 */
const QUOTE = 34, COMMA = 44, BACKSLASH = 92, OPEN = 123, CLOSE = 125, OPEN_LIST = 91, CLOSE_LIST = 93
const isSpace = (byte: number) => byte === 32 || byte === 10 || byte === 13 || byte === 9

/**
 * Calls `onField` for each field of the object, and `onEntry` for each entry of the field `inside`
 * when that is an object. Throws when the text is cut or is not a JSON object.
 */
export async function readInParts(
  chunks: AsyncIterable<Uint8Array>,
  inside: string,
  onField: (key: string, value: unknown) => void,
  onEntry: (key: string, value: unknown) => void,
): Promise<void> {
  const fail = (): never => { throw new SyntaxError('Not a whole JSON object') }
  const start = new RegExp(`^\\s*"${inside}"\\s*:\\s*$`)
  let depth = 0
  let quoted = false
  let escaped = false
  let ended = false
  let split = 1 // depth whose commas separate the parts: 1, or 2 while in `inside`
  let parts = 0 // parts read since the bracket that opened this depth
  let closedInside = false
  let held: Buffer[] = []

  const take = (chunk: Buffer, from: number, to: number): string => {
    const text = Buffer.concat([...held, chunk.subarray(from, to)]).toString('utf8')
    held = []
    return text
  }
  const finish = (text: string, last: boolean): void => {
    if (closedInside) {
      // What is left after the entries of `inside` were handed over
      if (text.trim()) fail()
      closedInside = false
      parts++
      return
    }
    if (!text.trim()) {
      if (last && parts === 0) return
      fail()
    }
    const pair = Object.entries(JSON.parse(`{${text}}`) as Record<string, unknown>)
    if (pair.length !== 1) fail()
    parts++
    if (split === 2) onEntry(pair[0][0], pair[0][1])
    else onField(pair[0][0], pair[0][1])
  }

  for await (const bytes of chunks) {
    const chunk = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength)
    let from = 0
    for (let i = 0; i < chunk.length; i++) {
      const byte = chunk[i]
      if (quoted) {
        if (escaped) escaped = false
        else if (byte === BACKSLASH) escaped = true
        else if (byte === QUOTE) quoted = false
        continue
      }
      if (depth === 0) {
        if (isSpace(byte)) continue
        if (byte !== OPEN || ended) fail()
        depth = 1
        from = i + 1
      } else if (byte === QUOTE) {
        quoted = true
      } else if (byte === OPEN || byte === OPEN_LIST) {
        depth++
        if (byte === OPEN && depth === 2 && split === 1 && !closedInside) {
          const before = Buffer.concat([...held, chunk.subarray(from, i)])
          if (before.length < 100 && start.test(before.toString('utf8'))) {
            held = []
            from = i + 1
            split = 2
            parts = 0
          }
        }
      } else if (byte === COMMA && depth === split) {
        finish(take(chunk, from, i), false)
        from = i + 1
      } else if (byte === CLOSE || byte === CLOSE_LIST) {
        if (depth === split) {
          if (byte !== CLOSE) fail()
          finish(take(chunk, from, i), true)
          from = i + 1
          if (split === 2) {
            split = 1
            closedInside = true
          } else ended = true
        }
        depth--
      }
    }
    // A copy: the part of a chunk we keep must not hold the whole chunk
    if (depth > 0 && from < chunk.length) held.push(Buffer.from(chunk.subarray(from)))
  }
  if (!ended) fail()
}
