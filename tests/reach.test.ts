import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, symlinkSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { analyzeReach, fileContexts, runtimeImports, splitReachArgs } from '../src/reach.js'
import type { ReachReport } from '../src/reach.js'
import { formatReach, rotationSteps } from '../src/reach-text.js'
import { accountCredentials, readEnvSecrets, secretKind } from '../src/secrets.js'
import { scanExposure } from '../src/exposure.js'

function withProject(files: Record<string, string>, body: (dir: string, home: string) => void) {
  const dir = mkdtempSync(join(tmpdir(), 'depguard-reach-'))
  const home = mkdtempSync(join(tmpdir(), 'depguard-home-'))
  try {
    for (const [path, text] of Object.entries(files)) {
      mkdirSync(dirname(join(dir, path)), { recursive: true })
      writeFileSync(join(dir, path), text)
    }
    body(dir, home)
  } finally {
    rmSync(dir, { recursive: true, force: true })
    rmSync(home, { recursive: true, force: true })
  }
}

const pkg = (name: string, deps: string[] = [], more: object = {}, version = '1.0.0') =>
  JSON.stringify({ name, version, dependencies: Object.fromEntries(deps.map(d => [d, '*'])), ...more })
const nm = (name: string, deps: string[] = [], more: object = {}, version = '1.0.0') =>
  ({ [`node_modules/${name}/package.json`]: pkg(name, deps, more, version) })
const where = (r: ReachReport, i = 0) => Object.fromEntries((r.query?.matches[i]?.runsIn ?? []).map(x => [x.context, x.path.join(' > ')]))

describe('runtimeImports', () => {
  it('finds every form that loads a package', () => {
    const r = runtimeImports(`import a from 'a'\nimport {\n b\n} from "b/sub"\nimport 'c'\nexport * from '@s/d/x'\nconst e = require('e')\nawait import('f')\nimport G, { type H } from 'g'`)
    assert.deepEqual([...r.packages].sort(), ['@s/d', 'a', 'b', 'c', 'e', 'f', 'g'])
  })
  it('ignores what disappears before running', () => {
    const r = runtimeImports(`import type { A } from 'a'\nexport type { B } from 'b'\ndeclare module 'c' {}\n// import d from 'd'\n * require('e')\nimport type from 'kept'`)
    assert.deepEqual([...r.packages], ['kept'])
  })
  it('a glob in a string does not hide the imports after it', () => {
    assert.ok(runtimeImports(`const g = 'src/**/*.ts'\nimport a from 'a'\nconst h = '**/*.js'`).packages.has('a'))
  })
  it('an import written inside a string is not an import', () => {
    assert.equal(runtimeImports(`write('a.js', "import x from 'x'")`).packages.size, 0)
    assert.ok(runtimeImports(`import a from 'a';import b from 'b'`).packages.has('b'))
  })
  it('tells built-ins and run-time names apart', () => {
    assert.equal(runtimeImports(`import fs from 'node:fs'`).usesNode, true)
    assert.equal(runtimeImports(`import fs from 'node:fs'`).packages.size, 0)
    assert.equal(runtimeImports('require(name)').dynamic, true)
    assert.equal(runtimeImports(`require('x')`).dynamic, false)
  })
})

describe('fileContexts', () => {
  it('classifies by file and by kind of project', () => {
    assert.deepEqual(fileContexts('src/a.test.ts', 'node', false), ['tools'])
    assert.deepEqual(fileContexts('vite.config.ts', 'ui', true), ['tools'])
    assert.deepEqual(fileContexts('src/index.ts', 'node', false), ['app'])
    assert.deepEqual(fileContexts('src/App.tsx', 'ui', false), ['browser'])
    assert.deepEqual(fileContexts('app/api/pay/route.ts', 'both', false), ['app'])
  })
  it('claims both places when the file does not say', () => {
    assert.deepEqual(fileContexts('app/page.tsx', 'both', false), ['app', 'browser'])
    assert.deepEqual(fileContexts('src/util.ts', 'mixed', false), ['app', 'browser'])
  })
})

describe('analyzeReach', () => {
  const project = {
    'package.json': pkg('app', ['server-lib', 'plugin'], { devDependencies: { linter: '*' }, scripts: { lint: 'lint-it .' } }),
    'src/main.js': `require('server-lib')`,
    ...nm('server-lib', ['colors-x']), ...nm('colors-x'), ...nm('plugin'),
    ...nm('linter', ['colors-x'], { bin: { 'lint-it': 'x.js' } }),
  }

  it('gives the path to a transitive package in each place it runs', () => withProject(project, (dir, home) => {
    const r = analyzeReach(dir, { package: 'colors-x', home })
    assert.deepEqual(where(r), { app: 'src/main.js > server-lib > colors-x', tools: 'package.json scripts > linter > colors-x' })
    assert.deepEqual([r.stats.packages, r.stats.app, r.stats.tools, r.stats.noPathFound], [4, 2, 2, 1])
  }))

  it('never calls a package without a path unreachable', () => withProject(project, (dir, home) => {
    const text = formatReach(analyzeReach(dir, { package: 'plugin', home }))
    assert.match(text, /No import path found/)
    assert.match(text, /treat it as able to run anywhere/)
    assert.doesNotMatch(text, /unreachable|cannot run|safe/i)
  }))

  it('keeps two versions of a package apart', () => withProject({
    'package.json': pkg('app', ['a']), 'index.js': `require('a')`, ...nm('a', ['b']), ...nm('b', [], {}, '2.0.0'),
    'node_modules/a/node_modules/b/package.json': pkg('b', [], {}, '1.0.0'),
  }, (dir, home) => {
    const m = analyzeReach(dir, { package: 'b', home }).query?.matches ?? []
    assert.deepEqual(m.map(x => [x.version, x.runsIn.length]).sort(), [['1.0.0', 1], ['2.0.0', 0]])
    assert.equal(analyzeReach(dir, { package: 'b@2.0.0', home }).query?.matches.length, 1)
  }))

  it('follows the pnpm layout through its symlinks', () => withProject({
    'package.json': pkg('app', ['a']), 'index.js': `require('a')`,
    'node_modules/.pnpm/a@1.0.0/node_modules/a/package.json': pkg('a', ['b']),
    'node_modules/.pnpm/b@1.0.0/node_modules/b/package.json': pkg('b'),
  }, (dir, home) => {
    const store = join(dir, 'node_modules/.pnpm')
    symlinkSync(join(store, 'a@1.0.0/node_modules/a'), join(dir, 'node_modules/a'), 'junction')
    symlinkSync(join(store, 'b@1.0.0/node_modules/b'), join(store, 'a@1.0.0/node_modules/b'), 'junction')
    const r = analyzeReach(dir, { package: 'b', home })
    assert.deepEqual(where(r), { app: 'index.js > a > b' })
    assert.equal(r.stats.packages, 2)
  }))

  it('reads the npm lock file when nothing is installed', () => withProject({
    'package.json': pkg('app', ['a']), 'index.js': `require('a')`,
    'package-lock.json': JSON.stringify({ lockfileVersion: 3, packages: { '': {}, 'node_modules/a': { version: '1.0.0', dependencies: { b: '1' } }, 'node_modules/a/node_modules/b': { version: '1.0.0' } } }),
  }, (dir, home) => {
    const r = analyzeReach(dir, { package: 'b', home })
    assert.equal(r.source, 'lockfile')
    assert.deepEqual(where(r), { app: 'index.js > a > b' })
  }))

  it('says so when there is nothing to read the graph from', () => withProject({ 'package.json': pkg('app', ['a']), 'pnpm-lock.yaml': '' }, (dir, home) => {
    const r = analyzeReach(dir, { home })
    assert.equal(r.source, 'none')
    assert.match(r.notes.join(' '), /not installed/)
  }))

  it('a workspace: each package is classified on its own', () => withProject({
    'package.json': JSON.stringify({ name: 'mono', workspaces: ['apps/*'] }),
    'apps/api/package.json': pkg('api', ['express', 'shared-x']), 'apps/api/src/main.ts': `import e from 'express'\nimport s from 'shared-x'`,
    'apps/web/package.json': pkg('web', ['react-dom', 'shared-x']), 'apps/web/src/App.tsx': `import s from 'shared-x'`,
    ...nm('express'), ...nm('shared-x'), ...nm('react-dom'),
  }, (dir, home) => {
    assert.deepEqual(Object.keys(where(analyzeReach(dir, { package: 'shared-x', home }))).sort(), ['app', 'browser'])
    assert.deepEqual(Object.keys(where(analyzeReach(dir, { package: 'express', home }))), ['app'])
  }))

  it('a rendering framework runs in the app and the browser without being imported', () => withProject({
    'package.json': pkg('site', ['next', 'react'], { scripts: { build: 'next build', start: 'next start' } }),
    'app/page.jsx': 'export default () => null', ...nm('next', [], { bin: { next: 'n.js' } }), ...nm('react'),
  }, (dir, home) => {
    assert.deepEqual(Object.keys(where(analyzeReach(dir, { package: 'next', home }))), ['app', 'browser', 'tools'])
  }))

  it('install scripts depend on the project, not on the package', () => {
    withProject({ ...project, 'package-lock.json': '{}' }, (dir, home) => assert.equal(analyzeReach(dir, { home }).installScripts.run, 'yes'))
    withProject({ ...project, 'package-lock.json': '{}', '.npmrc': 'ignore-scripts=true' }, (dir, home) => assert.equal(analyzeReach(dir, { home }).installScripts.run, 'no'))
  })
})

describe('secrets', () => {
  it('kinds, by name', () => {
    const kinds: Record<string, string | null> = {
      DATABASE_URL: 'database', DB_PASSWORD: 'database', PGPASSWORD: 'database', STRIPE_SECRET_KEY: 'payment', STRIPE_WEBHOOK_SECRET: 'payment',
      NPM_TOKEN: 'publishing', GITHUB_TOKEN: 'publishing', AWS_SECRET_ACCESS_KEY: 'cloud', JWT_SECRET: 'signing', ENCRYPTION_KEY: 'encryption', APP_KEY: 'encryption', OPENAI_API_KEY: 'api-key',
      PORT: null, DB_HOST: null, TOKEN_TTL: null, JWT_EXPIRES_IN: null, STRIPE_PUBLISHABLE_KEY: null, NEXT_PUBLIC_API_KEY: null, VITE_TOKEN: null, JWT_PUBLIC_KEY: null, KEYCLOAK_URL: null,
    }
    for (const [name, kind] of Object.entries(kinds)) assert.equal(secretKind(name), kind, name)
  })

  it('skips templates, comments, empty values and placeholders', () => withProject({
    '.env': '# API_KEY=x\nA_TOKEN=\nB_TOKEN=changeme\nC_TOKEN="real"\nexport D_TOKEN=real\n', '.env.example': 'E_TOKEN=real', '.env.local': 'F_TOKEN=real',
  }, dir => assert.deepEqual(readEnvSecrets(dir).map(s => s.name).sort(), ['C_TOKEN', 'D_TOKEN', 'F_TOKEN'])))

  it('account credentials: an .npmrc without a token is not one', () => withProject({}, (_dir, home) => {
    writeFileSync(join(home, '.npmrc'), 'min-release-age=1\n')
    assert.deepEqual(accountCredentials(home), [])
    writeFileSync(join(home, '.npmrc'), '//registry.npmjs.org/:_authToken=x\n')
    assert.deepEqual(accountCredentials(home).map(a => a.path), ['~/.npmrc'])
  }))

  it('rotation order: what spreads first, encryption last, and only what exists', () => {
    const s = (name: string) => ({ name, kind: secretKind(name) ?? 'api-key', file: '.env' })
    const steps = rotationSteps([{ label: 'npm token', path: '~/.npmrc' }], ['ENCRYPTION_KEY', 'JWT_SECRET', 'DATABASE_URL'].map(s))
    assert.deepEqual(steps.map(x => x.split(':')[0]), ['Revoke first what could spread the attack', 'Then money, data and other services', 'Then signing keys', 'Encryption keys need a plan'])
    assert.deepEqual(rotationSteps([], []), [])
    assert.doesNotMatch(rotationSteps([], [s('JWT_SECRET')], false).join(), /JWT_SECRET/)
  })
})

describe('no secret value ever leaves', () => {
  const BAIT = 'b41t-do-not-print'
  const files = {
    'package.json': pkg('app', ['event-stream']), 'index.js': `require('event-stream')`,
    'package-lock.json': JSON.stringify({ lockfileVersion: 3, packages: { '': {}, 'node_modules/event-stream': { version: '3.3.6' } } }),
    '.env': `STRIPE_SECRET_KEY=${BAIT}\nDATABASE_URL="postgres://u:${BAIT}@h/db"\nWEIRD LINE ${BAIT}\n`,
    ...nm('event-stream', [], {}, '3.3.6'),
  }
  const withHome = (home: string) => {
    writeFileSync(join(home, '.npmrc'), `//registry.npmjs.org/:_authToken=${BAIT}\n`)
    mkdirSync(join(home, '.aws')); writeFileSync(join(home, '.aws/credentials'), BAIT)
  }

  it('reach, as text and JSON', () => withProject(files, (dir, home) => {
    withHome(home)
    const r = analyzeReach(dir, { package: 'event-stream', home })
    assert.equal(r.secrets.length, 2)
    assert.equal(r.account.length, 2)
    assert.ok(!(JSON.stringify(r) + formatReach(r)).includes(BAIT))
  }))

  it('exposure: when, where and what to rotate; names only when asked', () => withProject(files, (dir, home) => {
    withHome(home)
    const scan = (secretNames: boolean) => scanExposure({ roots: [dir], includeGlobal: false, includeCache: false, home, secretNames })
    const r = scan(true)
    const loc = r.findings[0].locations[0]
    assert.deepEqual(loc.runsIn, [{ context: 'app', path: ['index.js', 'event-stream'] }])
    assert.match(loc.onDiskSince ?? '', /^\d{4}-\d\d-\d\dT/)
    const steps = r.nextSteps
    const at = (t: RegExp) => steps.findIndex(s => t.test(s))
    assert.ok(at(/Disconnect this machine/) < at(/Revoke first/), 'isolate before revoking')
    assert.ok(at(/Revoke first/) < at(/Then cloud/) && at(/Then cloud/) < at(/Then money/))
    assert.match(steps.join(), /STRIPE_SECRET_KEY/)
    assert.ok(!JSON.stringify(r).includes(BAIT))
    const quiet = JSON.stringify(scan(false))
    assert.doesNotMatch(quiet, /STRIPE_SECRET_KEY|DATABASE_URL/)
    assert.match(quiet, /1 payment variable in \.env files, 1 database variable in \.env files/)
  }))
})

describe('reach CLI', () => {
  const root = join(dirname(fileURLToPath(import.meta.url)), '..')
  const run = (...args: string[]) => spawnSync(process.execPath, ['--import', 'tsx', 'src/cli.ts', 'reach', ...args], { cwd: root, encoding: 'utf8', env: { ...process.env, DEPGUARD_OFFLINE: '1' } })

  it('tells a package from a path', () => {
    assert.deepEqual(splitReachArgs([]), {})
    assert.deepEqual(splitReachArgs(['chalk']), { package: 'chalk' })
    assert.deepEqual(splitReachArgs(['./app']), { path: './app' })
    assert.deepEqual(splitReachArgs(['@s/x', 'app']), { package: '@s/x', path: 'app' })
  })

  it('exits 0 for a package that is there, 1 when it is not or the folder does not exist', () => withProject({ 'package.json': pkg('app', ['a']), 'index.js': `require('a')`, ...nm('a') }, dir => {
    const ok = run('a', dir)
    assert.equal(ok.status, 0, ok.stderr)
    assert.match(ok.stdout, /APP {6}index\.js > a/)
    assert.match(ok.stdout, /says nothing about a itself/)
    const missing = run('zzz', dir)
    assert.equal(missing.status, 1)
    assert.match(missing.stdout, /zzz was not found among the 1 installed package/)
    assert.match(run('a', join(dir, 'nope')).stderr, /No such folder/)
  }))
})
