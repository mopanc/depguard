import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { readInParts } from '../src/package-stream.js'
import { clearCache, disableDiskCache, fetchPackage, slimPackage } from '../src/registry.js'
import type { NpmPackageData } from '../src/types.js'

async function* cut(text: string, size: number): AsyncGenerator<Uint8Array> {
  const bytes = Buffer.from(text)
  for (let at = 0; at < bytes.length; at += size) yield bytes.subarray(at, at + size)
}

async function read(text: string, size = 7): Promise<Record<string, unknown>> {
  const fields: Record<string, unknown> = {}
  const entries: Record<string, unknown> = {}
  let inside = false
  await readInParts(cut(text, size), 'versions', (k, v) => { fields[k] = v }, (k, v) => { inside = true; entries[k] = v })
  return inside ? { ...fields, versions: entries } : fields
}

const TRICKY = {
  name: 'a',
  readme: 'quotes " and \\ and } ] , { [ "versions":{ and ção 🙂 \u2028',
  nested: { versions: { '9.9.9': { not: 'a version' } } },
  list: [1, [2, { a: ',' }], 'x'],
  versions: { '1.0.0': { scripts: { a: 'echo "}"' }, deps: {} }, '1.0.1-β': { n: null, e: [], s: '\\"' } },
  after: false,
}

describe('readInParts', () => {
  it('reads the same as JSON.parse, wherever the chunks are cut', async () => {
    for (const text of [JSON.stringify(TRICKY), JSON.stringify(TRICKY, null, 2), JSON.stringify(TRICKY).replace('"versions":{"1', '"versions" : \n{"1')]) {
      for (let size = 1; size < 40; size++) assert.deepEqual(await read(text, size), TRICKY, `chunks of ${size}`)
    }
  })

  it('reads empty objects, and a field of that name that is not an object', async () => {
    assert.deepEqual(await read('{}'), {})
    assert.deepEqual(await read(' {"versions":{ },"a":1} '), { a: 1 })
    assert.deepEqual(await read('{"versions":[{"a":1}],"b":null}'), { versions: [{ a: 1 }], b: null })
  })

  it('refuses an answer cut at any point, so half the versions never pass for all', async () => {
    const text = JSON.stringify(TRICKY)
    for (let end = 0; end < Buffer.byteLength(text); end++) {
      const part = Buffer.from(text).subarray(0, end).toString('latin1')
      await assert.rejects(read(part), undefined, `cut at ${end}`)
    }
  })

  it('refuses what JSON.parse refuses', async () => {
    for (const text of ['[]', '"a"', 'null', '<html>', '{"a":1,}', '{,"a":1}', '{"a":1}}', '{"a":1}{"b":2}', '{"a":[1}', '{"a":1]', '{"versions":{"1":{}],"a":1}', '{"versions":{"1":{},}}', '{"versions":{"1":{}} 5}', '{"versions":{"1":{}}{}}', '{a:1}']) {
      assert.throws(() => { const v: unknown = JSON.parse(text); if (!v || typeof v !== 'object' || Array.isArray(v)) throw new Error('not an object') }, undefined, text)
      for (const size of [1, 3, 99]) await assert.rejects(read(text, size), undefined, text)
    }
  })
})

describe('fetchPackage while the answer arrives', () => {
  it('gives what slimPackage gives for the whole answer, with the name after the versions too', async () => {
    disableDiskCache()
    const data = {
      versions: { '1.0.0': { license: 'MIT', scripts: { postinstall: 'node a.js' }, readme: 'x', dist: { attestations: { url: 'u' } } }, '2.0.0': { license: 'MIT', _npmUser: { name: 'n', email: 'e' } } },
      time: { created: '2020-01-01' }, 'dist-tags': { latest: '2.0.0' }, readme: 'long', name: 'stream-test',
    }
    clearCache()
    const got = await fetchPackage('stream-test', async () => new Response(JSON.stringify(data)))
    assert.deepEqual(got, slimPackage(data as unknown as NpmPackageData))
    clearCache()
    assert.equal(await fetchPackage('stream-test', async () => new Response(JSON.stringify(data).slice(0, -20))), null)
  })
})
