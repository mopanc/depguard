import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs'
import { join, dirname } from 'node:path'
import { tmpdir } from 'node:os'
import { fileURLToPath } from 'node:url'

const repoRoot = join(dirname(fileURLToPath(import.meta.url)), '..')

function run(args: string[]) {
  return spawnSync(process.execPath, ['--import', 'tsx', 'src/cli.ts', 'exposure', ...args, '--skip-global', '--skip-cache'], {
    cwd: repoRoot, encoding: 'utf8', env: { ...process.env, NO_COLOR: '1' },
  })
}

function withDir(body: (dir: string) => void) {
  const dir = mkdtempSync(join(tmpdir(), 'depguard-exposure-cli-'))
  try { body(dir) } finally { rmSync(dir, { recursive: true, force: true }) }
}

const lock = (packages: Record<string, { version: string }>) =>
  JSON.stringify({ name: 'app', lockfileVersion: 3, packages: { '': { name: 'app' }, ...packages } })

describe('exposure CLI verdict', () => {
  it('says plainly when the scanned code is clean', () => withDir(dir => {
    mkdirSync(join(dir, 'app'))
    writeFileSync(join(dir, 'app', 'package-lock.json'), lock({ 'node_modules/event-stream': { version: '3.3.4' } }))
    const r = run([dir])
    assert.equal(r.status, 0)
    assert.match(r.stdout, /CLEAN {2}What was scanned is not affected by any known npm malware/)
    assert.match(r.stdout, /What this means/)
  }))

  it('does not call an empty folder clean', () => withDir(dir => {
    const r = run([dir])
    assert.equal(r.status, 0)
    assert.match(r.stdout, /NOTHING TO CHECK/)
    assert.doesNotMatch(r.stdout, /CLEAN/)
  }))

  it('reports a known-malicious version and exits 2', () => withDir(dir => {
    mkdirSync(join(dir, 'app'))
    writeFileSync(join(dir, 'app', 'package-lock.json'), lock({ 'node_modules/event-stream': { version: '3.3.6' } }))
    const r = run([dir])
    assert.equal(r.status, 2)
    assert.match(r.stdout, /EXPOSED {2}1 known-malicious package version found\n/)
  }))
})
