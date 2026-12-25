import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { execFileSync } from 'node:child_process'
import { checkProject } from '../src/check.js'
import type { CheckReport } from '../src/check.js'

function project(files: Record<string, string>, opts: { git?: boolean; commit?: string[] } = {}): { dir: string; home: string; done: () => void } {
  const dir = mkdtempSync(join(tmpdir(), 'depguard-check-'))
  const home = mkdtempSync(join(tmpdir(), 'depguard-home-'))
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(join(dir, path, '..'), { recursive: true })
    writeFileSync(join(dir, path), text)
  }
  if (opts.git) {
    const g = (...args: string[]) => execFileSync('git', args, { cwd: dir, stdio: 'ignore' })
    g('init', '-q')
    for (const f of opts.commit ?? []) g('add', f)
  }
  return { dir, home, done: () => { rmSync(dir, { recursive: true, force: true }); rmSync(home, { recursive: true, force: true }) } }
}

const item = (r: CheckReport, id: string) => r.items.find(i => i.id === id)

describe('depguard check', () => {
  it('a bare npm project: every gap reported, each with its fix', () => {
    const p = project({ 'package.json': '{"name":"app"}', 'package-lock.json': '{}' }, { git: true })
    try {
      const r = checkProject(p.dir, { home: p.home })
      assert.equal(r.packageManager, 'npm')
      assert.equal(item(r, 'lockfile')?.status, 'fix')
      assert.equal(item(r, 'lockfile')?.fix, 'git add package-lock.json')
      assert.equal(item(r, 'cooldown')?.status, 'fix')
      assert.match(item(r, 'cooldown')?.fix ?? '', /min-release-age 1/)
      assert.equal(item(r, 'install-scripts')?.status, 'fix')
      assert.equal(item(r, 'ci-install')?.status, 'info')
      assert.equal(item(r, 'agent-hook')?.status, 'info') // no Claude Code in the temporary home
      assert.ok(r.summary.fix >= 3)
    } finally { p.done() }
  })

  it('a well set up npm project passes', () => {
    const p = project({
      'package.json': '{"name":"app"}',
      'package-lock.json': '{}',
      '.npmrc': 'min-release-age=3\nignore-scripts=true\n',
      '.github/workflows/ci.yml': 'jobs:\n  t:\n    steps:\n      - run: npm ci\n      - run: npm test\n',
    }, { git: true, commit: ['package-lock.json'] })
    try {
      const r = checkProject(p.dir, { home: p.home })
      assert.equal(item(r, 'lockfile')?.status, 'ok')
      assert.equal(item(r, 'cooldown')?.status, 'ok')
      assert.match(item(r, 'cooldown')?.fact ?? '', /3 days \(project \.npmrc\)/)
      assert.equal(item(r, 'install-scripts')?.status, 'ok')
      assert.equal(item(r, 'ci-install')?.status, 'ok')
    } finally { p.done() }
  })

  it('a bare npm install in CI is reported; a global tool install is not', () => {
    const p = project({
      'package.json': '{}', 'package-lock.json': '{}',
      '.github/workflows/ci.yml': 'jobs:\n  t:\n    steps:\n      - run: npm install -g pnpm\n      - run: |\n          npm install --no-audit\n          npm test\n',
    })
    try {
      const ci = item(checkProject(p.dir, { home: p.home }), 'ci-install')
      assert.equal(ci?.status, 'fix')
      assert.match(ci?.fact ?? '', /ci\.yml: npm install --no-audit/)
      assert.doesNotMatch(ci?.fact ?? '', /-g pnpm/)
    } finally { p.done() }
  })

  it('pnpm: reads minimumReleaseAge, and flags dangerouslyAllowAllBuilds', () => {
    const p = project({ 'package.json': '{"packageManager":"pnpm@10.18.0"}', 'pnpm-lock.yaml': '', 'pnpm-workspace.yaml': 'minimumReleaseAge: 1440\n' })
    try {
      const r = checkProject(p.dir, { home: p.home })
      assert.equal(r.packageManager, 'pnpm')
      assert.match(item(r, 'cooldown')?.fact ?? '', /1440 minutes/)
      assert.equal(item(r, 'install-scripts')?.status, 'ok')
    } finally { p.done() }
    const q = project({ 'pnpm-lock.yaml': '', 'pnpm-workspace.yaml': 'dangerouslyAllowAllBuilds: true\n' })
    try {
      const r = checkProject(q.dir, { home: q.home })
      assert.equal(item(r, 'cooldown')?.status, 'fix')
      assert.equal(item(r, 'install-scripts')?.status, 'fix')
    } finally { q.done() }
  })

  it('pnpm without a pinned version: says what it cannot tell instead of guessing', () => {
    const p = project({ 'pnpm-lock.yaml': '' })
    try {
      assert.equal(item(checkProject(p.dir, { home: p.home }), 'install-scripts')?.status, 'info')
    } finally { p.done() }
  })

  it('yarn and bun settings', () => {
    const y = project({ 'yarn.lock': '', '.yarnrc.yml': 'npmMinimalAgeGate: 1d\nenableScripts: false\n' })
    try {
      const r = checkProject(y.dir, { home: y.home })
      assert.equal(r.packageManager, 'yarn')
      assert.match(item(r, 'cooldown')?.fact ?? '', /Set to 1d/)
      assert.equal(item(r, 'install-scripts')?.status, 'ok')
    } finally { y.done() }
    const c = project({ 'yarn.lock': '' })
    try {
      const r = checkProject(c.dir, { home: c.home })
      assert.equal(r.packageManager, 'yarn-classic')
      assert.equal(item(r, 'cooldown')?.status, 'info')
    } finally { c.done() }
    const b = project({ 'bun.lock': '', 'bunfig.toml': '[install]\nminimumReleaseAge = 86400 # one day\n' })
    try {
      const r = checkProject(b.dir, { home: b.home })
      assert.equal(r.packageManager, 'bun')
      assert.match(item(r, 'cooldown')?.fact ?? '', /86400 seconds/)
      assert.equal(item(r, 'install-scripts')?.status, 'ok')
    } finally { b.done() }
  })

  it('a folder that is not a JavaScript project reports nothing to fix', () => {
    const p = project({ 'Cargo.toml': '[package]\nname = "x"\n', '.github/workflows/ci.yml': 'jobs: {}\n' })
    try {
      const r = checkProject(p.dir, { home: p.home })
      assert.equal(r.items.length, 0)
      assert.equal(r.summary.fix, 0)
      assert.match(r.note ?? '', /No package\.json or lock file/)
    } finally { p.done() }
  })

  it('min-release-age=0 counts as off', () => {
    const p = project({ 'package-lock.json': '{}', '.npmrc': 'min-release-age=0\n' })
    try {
      assert.equal(item(checkProject(p.dir, { home: p.home }), 'cooldown')?.status, 'fix')
    } finally { p.done() }
  })

  it('Claude Code without the hook is a fix; with the plugin enabled it is ok', () => {
    const p = project({ 'package-lock.json': '{}' })
    try {
      mkdirSync(join(p.home, '.claude'))
      writeFileSync(join(p.home, '.claude', 'settings.json'), '{}')
      assert.equal(item(checkProject(p.dir, { home: p.home }), 'agent-hook')?.status, 'fix')
      writeFileSync(join(p.home, '.claude', 'settings.json'), '{"enabledPlugins":{"depguard@depguard":true}}')
      assert.equal(item(checkProject(p.dir, { home: p.home }), 'agent-hook')?.status, 'ok')
    } finally { p.done() }
  })
})
