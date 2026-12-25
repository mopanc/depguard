import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { parseMinAge, resolveMinAgeHours, isExcludedFromMinAge, releaseAge, formatAge, formatWait, DEFAULT_MIN_AGE_HOURS } from '../src/release-age.js'
import type { NpmPackageData } from '../src/types.js'

const NOW = Date.parse('2026-12-25T12:00:00Z')
const hoursAgo = (h: number) => new Date(NOW - h * 3_600_000).toISOString()

function pkg(versions: Record<string, { at: string; deprecated?: string }>): NpmPackageData {
  const time: Record<string, string> = { created: hoursAgo(10_000) }
  const vs: NpmPackageData['versions'] = {}
  for (const [v, { at, deprecated }] of Object.entries(versions)) {
    time[v] = at
    vs[v] = { name: 'lib', version: v, ...(deprecated ? { deprecated } : {}) } as NpmPackageData['versions'][string]
  }
  return { name: 'lib', description: '', 'dist-tags': { latest: Object.keys(versions).pop() ?? '' }, time, versions: vs }
}

describe('parseMinAge', () => {
  it('reads hours, minutes, days and off', () => {
    assert.equal(parseMinAge('24'), 24)
    assert.equal(parseMinAge('24h'), 24)
    assert.equal(parseMinAge('3d'), 72)
    assert.equal(parseMinAge('90m'), 1.5)
    assert.equal(parseMinAge('0'), 0)
    assert.equal(parseMinAge(12), 12)
  })
  it('refuses what it cannot read instead of guessing', () => {
    assert.equal(parseMinAge('soon'), null)
    assert.equal(parseMinAge('-5'), null)
    assert.equal(parseMinAge(''), null)
    assert.equal(parseMinAge(undefined), null)
  })
})

describe('resolveMinAgeHours', () => {
  it('option, then DEPGUARD_MIN_AGE, then 24 hours', () => {
    assert.equal(resolveMinAgeHours(undefined, {}), DEFAULT_MIN_AGE_HOURS)
    assert.equal(DEFAULT_MIN_AGE_HOURS, 24)
    assert.equal(resolveMinAgeHours(undefined, { DEPGUARD_MIN_AGE: '3d' }), 72)
    assert.equal(resolveMinAgeHours(0, { DEPGUARD_MIN_AGE: '3d' }), 0)
    assert.equal(resolveMinAgeHours(undefined, { DEPGUARD_MIN_AGE: 'nonsense' }), 24)
  })
})

describe('isExcludedFromMinAge', () => {
  it('matches names and scopes from DEPGUARD_MIN_AGE_EXCLUDE', () => {
    const env = { DEPGUARD_MIN_AGE_EXCLUDE: 'my-lib, @my-org/*' }
    assert.equal(isExcludedFromMinAge('my-lib', env), true)
    assert.equal(isExcludedFromMinAge('@my-org/core', env), true)
    assert.equal(isExcludedFromMinAge('my-lib-2', env), false)
    assert.equal(isExcludedFromMinAge('@other/core', env), false)
    assert.equal(isExcludedFromMinAge('my-lib', {}), false)
  })
})

describe('releaseAge', () => {
  it('a release older than the wait is not too new', () => {
    const r = releaseAge(pkg({ '1.0.0': { at: hoursAgo(500) }, '1.1.0': { at: hoursAgo(30) } }), '1.1.0', 24, NOW)
    assert.equal(r?.tooNew, false)
    assert.equal(r?.previous, null)
  })

  it('a release inside the wait points to the newest older stable version of the same major', () => {
    const r = releaseAge(pkg({
      '1.0.0': { at: hoursAgo(900) },
      '1.4.0': { at: hoursAgo(400) },
      '2.0.0-beta.1': { at: hoursAgo(300) }, // pre-release: never suggested
      '1.5.0': { at: hoursAgo(200), deprecated: 'broken' }, // deprecated: never suggested
      '2.0.0': { at: hoursAgo(100) }, // other major
      '1.6.0': { at: hoursAgo(3) },
    }), '1.6.0', 24, NOW)
    assert.equal(r?.tooNew, true)
    assert.equal(r?.previous, '1.4.0')
    assert.equal(Math.round(r?.ageHours ?? 0), 3)
  })

  it('falls back to another major, and a version also inside the wait is never suggested', () => {
    const r = releaseAge(pkg({ '1.9.0': { at: hoursAgo(400) }, '2.0.0': { at: hoursAgo(10) }, '2.0.1': { at: hoursAgo(2) } }), '2.0.1', 24, NOW)
    assert.equal(r?.previous, '1.9.0')
  })

  it('0 turns the wait off', () => {
    const r = releaseAge(pkg({ '1.0.0': { at: hoursAgo(1) } }), '1.0.0', 0, NOW)
    assert.equal(r?.tooNew, false)
  })

  it('no publish time, no claim', () => {
    const p = pkg({ '1.0.0': { at: hoursAgo(1) } })
    delete p.time['1.0.0']
    assert.equal(releaseAge(p, '1.0.0', 24, NOW), null)
  })
})

describe('formatting', () => {
  it('reads naturally', () => {
    assert.equal(formatAge(0.25), '15 minutes')
    assert.equal(formatAge(1), '1 hour')
    assert.equal(formatAge(30), '30 hours')
    assert.equal(formatAge(72), '3 days')
    assert.equal(formatWait(24), '24-hour')
    assert.equal(formatWait(72), '3-day')
    assert.equal(formatWait(1.5), '2-hour')
    assert.equal(formatWait(0.5), '30-minute')
  })
})
