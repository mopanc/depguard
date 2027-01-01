import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, utimesSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { takeTurns } from '../src/take-turns.js'
import { fromStored, slimPackage, toStored } from '../src/registry.js'
import type { NpmPackageData } from '../src/types.js'

const dir = mkdtempSync(join(tmpdir(), 'depguard-turns-'))
after(() => rmSync(dir, { recursive: true, force: true }))
const nothing = () => undefined

describe('takeTurns', () => {
  it('lets one process work while the others wait for its copy', async () => {
    const place = join(dir, 'many')
    mkdirSync(place)
    const code = `
      import { takeTurns } from ${JSON.stringify(new URL('../src/take-turns.ts', import.meta.url).href)}
      import { appendFileSync, existsSync, readFileSync, writeFileSync } from 'node:fs'
      const copy = ${JSON.stringify(join(place, 'copy'))}
      const got = await takeTurns(${JSON.stringify(join(place, 'turn'))}, () => existsSync(copy) ? readFileSync(copy, 'utf8') : undefined, async () => {
        appendFileSync(${JSON.stringify(join(place, 'log'))}, 'x')
        await new Promise(r => setTimeout(r, 600))
        writeFileSync(copy, 'done')
        return 'done'
      })
      process.stdout.write(got)`
    const answers = await Promise.all(Array.from({ length: 4 }, () => new Promise<string>(resolve => {
      const child = spawn(process.execPath, ['--import', 'tsx', '--input-type=module', '-e', code], { stdio: ['ignore', 'pipe', 'inherit'] })
      let out = ''
      child.stdout.on('data', d => { out += d })
      child.on('close', () => resolve(out))
    })))
    assert.deepEqual(answers, ['done', 'done', 'done', 'done'])
    assert.equal(readFileSync(join(place, 'log'), 'utf8'), 'x')
    assert.deepEqual(readdirSync(place).sort(), ['copy', 'log'])
  })

  it('does not wait for a process that ended, or for a turn taken long ago', async () => {
    const turn = join(dir, 'left')
    const started = Date.now()
    writeFileSync(turn, '999999999')
    assert.equal(await takeTurns(turn, nothing, async () => 1), 1)
    writeFileSync(turn, String(process.ppid))
    utimesSync(turn, new Date(0), new Date(0))
    assert.equal(await takeTurns(turn, nothing, async () => 2), 2)
    assert.ok(Date.now() - started < 2000)
    assert.equal(existsSync(turn), false)
  })

  it('works alone when the other one fails, or when turns cannot be taken', async () => {
    const turn = join(dir, 'fails')
    writeFileSync(turn, String(process.ppid))
    setTimeout(() => rmSync(turn), 150)
    assert.equal(await takeTurns(turn, nothing, async () => 3), 3)
    writeFileSync(join(dir, 'a-file'), '')
    assert.equal(await takeTurns(join(dir, 'a-file', 'turn'), nothing, async () => 4), 4)
  })

  it('gives the turn back when the work throws, and shares one run inside a process', async () => {
    const turn = join(dir, 'throws')
    await assert.rejects(takeTurns(turn, nothing, async () => { throw new Error('no') }), /no/)
    assert.equal(existsSync(turn), false)
    let times = 0
    const work = async () => { await new Promise(r => setTimeout(r, 20)); return ++times }
    assert.deepEqual(await Promise.all([takeTurns(turn, nothing, work), takeTurns(turn, nothing, work)]), [1, 1])
  })
})

describe('a package on disk', () => {
  it('comes back the same, with each repeated value written once', () => {
    const scripts = { test: 'a long command that every version repeats' }
    const data = slimPackage({
      name: 'a', 'dist-tags': { latest: '1.0.9' }, time: { created: '2020-01-01' }, license: 'MIT', keywords: ['k'],
      versions: Object.fromEntries(Array.from({ length: 10 }, (_, i) => [`1.0.${i}`, { license: i ? 'MIT' : null, scripts, deprecated: i === 3 ? 'old' : undefined, dependencies: { b: `^${i}` }, dist: { attestations: i > 5 ? { url: 'u' } : undefined } }])),
    } as unknown as NpmPackageData)
    const text = JSON.stringify(toStored(data))
    assert.deepEqual(JSON.parse(JSON.stringify(fromStored(JSON.parse(text)))), JSON.parse(JSON.stringify(data)))
    assert.equal(text.split(scripts.test).length, 2)
  })
})
