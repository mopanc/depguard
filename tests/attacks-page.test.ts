import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { isVersionCompromised } from '../src/advisory-db.js'

// The public case pages promise that `exposure` finds every version they list.
describe('attack pages', () => {
  const dir = new URL('../docs/attacks/', import.meta.url)
  for (const file of readdirSync(dir).filter(f => f.endsWith('.html') && f !== 'index.html')) {
    it(`${file}: every version listed is in the database`, () => {
      const listed = [...readFileSync(new URL(file, dir), 'utf8').matchAll(/<li><code>([^<]+)@([^<@]+)<\/code>/g)]
      assert.ok(listed.length > 0)
      assert.deepEqual(listed.filter(m => !isVersionCompromised(m[1], m[2])).map(m => m[0]), [])
    })
  }

  it('the Portuguese pages and home example match the English ones, with nothing left to translate', async () => {
    const { build, outdated } = await import(new URL('../scripts/attacks-pt.mjs', import.meta.url).href)
    const { out, problems } = build()
    assert.deepEqual([...problems, ...outdated(out)], [])
  })
})
