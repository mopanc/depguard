import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { isVersionCompromised } from '../src/advisory-db.js'

// The public case pages promise that `exposure` finds every version they list.
describe('attack pages', () => {
  const dir = new URL('../docs/attacks/', import.meta.url)
  for (const file of readdirSync(dir).filter(f => f.endsWith('.html'))) {
    it(`${file}: every version listed is in the database`, () => {
      const listed = [...readFileSync(new URL(file, dir), 'utf8').matchAll(/<li><code>([^<]+)@([^<@]+)<\/code>/g)]
      assert.ok(listed.length > 0)
      assert.deepEqual(listed.filter(m => !isVersionCompromised(m[1], m[2])).map(m => m[0]), [])
    })
  }

  it('every diagram uses lanes that exist, and says how depguard comes in', () => {
    const js = readFileSync(new URL('attacks.js', dir), 'utf8')
    const lanes = new Map([...js.matchAll(/^ {4}(\w+): \{ (foe: .*) \},$/gm)].map(m => [m[1], [...m[2].matchAll(/(\w+): \[/g)].map(x => x[1])]))
    const players = ['attacks.html', 'attacks/chalk-debug.html', 'index.html'].flatMap(f => [...readFileSync(new URL(`../${f}`, dir), 'utf8').matchAll(/data-scene="(\w+)">([\s\S]*?)<\/ol>/g)])
    assert.equal(players.length, 13)
    for (const [, scene, body] of players) {
      const known = lanes.get(scene) ?? [], flows = [...body.matchAll(/data-flow="(\w+)&gt;(\w+)"/g)].map(m => [m[1], m[2]])
      const used = [...flows.flat(), ...[...body.matchAll(/data-hit="([^"]+)"/g)].flatMap(m => m[1].split(','))]
      assert.deepEqual(used.filter(x => !known.includes(x)), [], scene)
      const guard = /class="guard" data-at="(\d)" data-kind="(stop|warn|after)"/.exec(body)
      assert.ok(guard, scene)
      // The wall stands between two lanes that touch. Found afterwards: one more step, and no wall.
      if (guard[2] === 'after') { assert.equal(Number(guard[1]), flows.length + 1); continue }
      const [from, to] = flows[Number(guard[1]) - 1].map(x => known.indexOf(x))
      assert.equal(to - from, 1, scene)
    }
  })

  it('the Portuguese pages and home example match the English ones, with nothing left to translate', async () => {
    const { build, outdated } = await import(new URL('../scripts/attacks-pt.mjs', import.meta.url).href)
    const { out, problems } = build()
    assert.deepEqual([...problems, ...outdated(out)], [])
  })
})
