/**
 * What reading a package's code found, kept once for every depguard on this computer.
 *
 * npm never changes the code of a published version, so the same version always gives the same
 * result. Without this, each agent session downloaded and read the same code again.
 */
import { diskGet, diskSet, turnPath } from './disk-cache.js'
import { takeTurns } from './take-turns.js'
import type { FetchFn } from './types.js'
import { DEPGUARD_VERSION } from './version.js'

interface CodeResult { skipped: boolean; skipReason?: string }

/** A package over the size limit always is. Any other reason, such as npm not answering, may pass. */
const isLasting = (r: CodeResult) => !r.skipped || Boolean(r.skipReason?.startsWith('Package too large'))

/** `parts` is everything the result depends on. The rules change with depguard, so its version counts too. */
export async function onceForAll<T extends CodeResult>(parts: unknown[], fetcher: FetchFn, work: () => Promise<T>): Promise<T> {
  // Only npm's own answers are shared, not those of a fetcher somebody passed in
  if (fetcher !== globalThis.fetch) return work()
  const key = `code:${JSON.stringify([DEPGUARD_VERSION, ...parts])}`
  const known = diskGet<T>(key)
  if (known) return known
  const get = async () => {
    const result = await work()
    if (isLasting(result)) diskSet(key, result)
    return result
  }
  const turn = turnPath(key)
  return turn ? takeTurns(turn, () => diskGet<T>(key) ?? undefined, get) : get()
}
