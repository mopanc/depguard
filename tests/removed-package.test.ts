/** npm answers 200 for a package that was removed, with dates and no versions. It cannot be installed, and it was not invented. */
import { describe, it, beforeEach } from 'node:test'
import assert from 'node:assert/strict'
import { audit, PACKAGE_NOT_FOUND_WARNING } from '../src/audit.js'
import { guard, REMOVED_MALWARE, REMOVED_PACKAGE } from '../src/guard.js'
import { score } from '../src/scorer.js'
import { clearCache, disableDiskCache } from '../src/registry.js'
import type { FetchFn } from '../src/types.js'

const removed = (async (input: string | URL | Request) => {
  const url = new URL(String(input))
  if (url.hostname !== 'registry.npmjs.org' || url.pathname.startsWith('/-/')) return Response.json({})
  return Response.json({ name: decodeURIComponent(url.pathname.slice(1)), time: { created: '2025-09-15T10:44:07Z', modified: '2026-09-25T07:57:26Z', '1.0.0': '2025-09-15T10:44:07Z' } })
}) as FetchFn

describe('a package removed from npm', () => {
  beforeEach(() => { clearCache(); disableDiskCache() })

  it('is refused by guard, without calling the name invented', async () => {
    const r = await guard('some-removed-package', { fetcher: removed })
    assert.equal(r.decision, 'block')
    assert.deepEqual(r.reasons, [REMOVED_PACKAGE])
  })

  it('says when versions of it are on record as malware', async () => {
    assert.ok((await guard('postmark-mcp', { fetcher: removed })).reasons.includes(REMOVED_MALWARE))
  })

  it('is "not found" for audit and has no score, instead of an error', async () => {
    const r = await audit('some-removed-package', 'MIT', removed)
    assert.equal(r.notFound, true)
    assert.ok(r.warnings.includes(PACKAGE_NOT_FOUND_WARNING))
    clearCache()
    await assert.doesNotReject(score('some-removed-package', { fetcher: removed }))
  })
})
