import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync, rmSync, existsSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { extractInstalls, lockfilesUsed, verdictFor, runHook, settingsPath, installHook, uninstallHook, hookCommand } from '../src/hook.js'
import { REMOVED_MALWARE } from '../src/guard.js'
import { disableDiskCache } from '../src/registry.js'
import type { GuardResult } from '../src/types.js'

// The answers saved on this computer must not decide a test
disableDiskCache()

const specs = (cmd: string) => extractInstalls(cmd).map(t => t.spec)

describe('extractInstalls', () => {
  it('finds packages in npm, pnpm, yarn and bun installs', () => {
    assert.deepEqual(specs('npm install express'), ['express'])
    assert.deepEqual(specs('npm i -D vitest @types/node@20.1.0'), ['vitest', '@types/node@20.1.0'])
    assert.deepEqual(specs('pnpm add --filter web react'), ['react'])
    assert.deepEqual(specs('yarn add lodash'), ['lodash'])
    assert.deepEqual(specs('yarn global add serve'), ['serve'])
    assert.deepEqual(specs('bun add zod'), ['zod'])
    assert.deepEqual(specs('cd app && NODE_ENV=dev npm install --registry https://r.example a; npm run build'), ['a'])
    assert.deepEqual(specs('sudo npm install -g "typescript@5.4.0"'), ['typescript@5.4.0'])
  })

  it('finds packages in workspaces, behind flags and through corepack', () => {
    for (const cmd of [
      'yarn workspace app add react@19.0.0', 'yarn --cwd app add react@19.0.0', 'yarn workspaces foreach -A --from app add react@19.0.0',
      'corepack yarn add react@19.0.0', 'npx -y yarn@4 add react@19.0.0', 'yarnpkg add react@19.0.0', 'yarn add -C react@19.0.0',
      'pnpm -r add react@19.0.0', 'pnpm --filter web add react@19.0.0', 'pnpm add -w react@19.0.0', 'pnpm -g add react@19.0.0', 'corepack pnpm@9 add react@19.0.0',
      'npm --prefix app install react@19.0.0', 'npm -w app i react@19.0.0', 'npm install -w app react@19.0.0', 'bun --cwd app add react@19.0.0',
      'yarn workspace app dlx react@19.0.0', 'pnpm --package=react@19.0.0 dlx react',
    ]) assert.deepEqual(specs(cmd), ['react@19.0.0'], cmd)
  })

  it('checks an update only when it says which version comes', () => {
    for (const cmd of ['yarn up a@2.0.0', 'yarn upgrade a@2.0.0', 'npm update a@2.0.0', 'pnpm up a@2.0.0', 'bun update a@2.0.0']) assert.deepEqual(specs(cmd), ['a@2.0.0'], cmd)
    for (const cmd of ['yarn up a', 'yarn upgrade a --latest', 'pnpm up -L a', 'bun update --latest a']) assert.deepEqual(specs(cmd), ['a'], cmd)
    for (const cmd of ['npm update a', 'yarn upgrade a', 'pnpm up', 'yarn upgrade-interactive', 'yarn', 'yarn install', 'yarn run up', 'yarn npm audit', 'npm run add x', 'pnpm --filter web test', 'npx yarn', 'yarn workspace app build', "yarn up '@babel/*'"]) assert.deepEqual(specs(cmd), [], cmd)
  })

  it('checks the package behind an alias, and the one a create command runs', () => {
    assert.deepEqual(specs('npm install foo@npm:bar@1.0.0 @a/b@npm:@c/d@2.0.0'), ['bar@1.0.0', '@c/d@2.0.0'])
    assert.deepEqual(specs('npm create vite@latest my-app -- --template vue'), ['create-vite@latest'])
    assert.deepEqual(specs('yarn create next-app web'), ['create-next-app'])
    assert.deepEqual(specs('pnpm create @scope/app x && npm init @other'), ['@scope/create-app', '@other/create'])
    assert.deepEqual(specs('npm init -y'), [])
  })

  it('checks npx only when it downloads', () => {
    assert.deepEqual(specs('npx -y create-vite@5.0.0 app'), ['create-vite@5.0.0'])
    assert.deepEqual(specs('npx --yes cowsay hi'), ['cowsay'])
    assert.deepEqual(specs('npx tsc --noEmit'), [])
    assert.deepEqual(specs('pnpm dlx shadcn add button'), ['shadcn'])
  })

  it('ignores lockfile installs, local paths, git and aliases', () => {
    assert.deepEqual(specs('npm install'), [])
    assert.deepEqual(specs('npm ci'), [])
    assert.deepEqual(specs('pnpm install --frozen-lockfile'), [])
    assert.deepEqual(specs('npm install ./pkg ../x.tgz file:../y git+https://g/x.git github:a/b user/repo'), [])
    assert.deepEqual(specs('git commit -m "npm install express"'), [])
    assert.deepEqual(specs('echo npm install express'), [])
  })

  const names = (command: string) => extractInstalls(command).map(t => t.spec).join(' ')

  it('finds installs inside other commands', () => {
    for (const command of [
      "bash -c 'npm install zz'", 'sh -lc "cd app && npm i zz"', "bash -eo pipefail -c 'npm i zz'", '(npm install zz)', '{ npm install zz; }',
      'x=$(npm install zz)', 'echo "$(npm install zz)"', '`npm install zz`', 'if true; then npm install zz; fi', 'for a in 1 2; do npm i zz; done',
      'nohup npm install zz &', 'timeout 60 npm i zz', 'sudo -E npm i zz', 'env -i A=1 npm i zz', "eval 'npm i zz'", '! npm i zz',
      'docker exec app npm i zz', 'echo zz | xargs npm i', 'npm i zz 2>&1', 'npm i zz>log.txt', 'npm i zz > log.txt', 'npm i \\\n  zz',
      "bash <<'EOF'\nnpm i zz\nEOF", 'cat <<EOF | sh\nnpm i zz\nEOF', "echo 'npm i zz' | bash", "bash <<< 'npm i zz'", "ssh host <<EOF\nnpm i zz\nEOF",
      "cat > run <<EOF\nnpm i zz\nEOF\nbash run", "cat > setup.sh <<EOF\nnpm i zz\nEOF", "cat > run <<EOF\n#!/bin/sh\nnpm i zz\nEOF",
      "cat > a.md <<EOF\ntext\nEOF\nnpm i zz", "bash -c \"bash -c 'npm i zz'\"", "echo it's && npm i zz", '# do not stop\nnpm i zz',
    ]) assert.equal(names(command), 'zz', command)
    assert.equal(names('npm i zz & npm i yy'), 'zz yy')
  })

  it('does not take text for commands', () => {
    for (const command of [
      "git commit -m 'a && npm install zz'", 'git commit -m "a\nnpm install zz\nb"', 'echo "docs; npm install zz"', "grep -r 'x\\|npx zz@1' .",
      "cat > a.md <<'EOF'\nnpm install zz\nEOF", 'gh pr create --body-file - <<EOF\nnpm install zz\nEOF', "git commit -F - <<EOF\nnpm i zz\nEOF",
      'ls # npm i zz', "python3 - <<'E'\nprint('x')\nnpm i zz\nE", 'npx tsc --noEmit -p .', '(npx tsc -p . && npx eslint src)',
    ]) assert.equal(names(command), '', command)
  })

  it('a cd inside a subshell does not move the commands after it', () => {
    const dir = mkdtempSync(join(tmpdir(), 'depguard-hook-cd-'))
    try {
      mkdirSync(join(dir, 'app'))
      const lock = join(dir, 'app', 'package-lock.json')
      writeFileSync(lock, '{}')
      assert.deepEqual(lockfilesUsed('(cd app && ls); npm ci', dir), [])
      assert.deepEqual(lockfilesUsed("bash -c 'cd app && npm ci'", dir), [lock])
      assert.deepEqual(lockfilesUsed('docker exec web npm ci', join(dir, 'app')), [])
    } finally { rmSync(dir, { recursive: true, force: true }) }
  })
})

const base: GuardResult = {
  package: 'x', decision: 'allow', exists: true, possibleTyposquat: false, similarTo: [], score: 80, reasons: [],
  auditSummary: { vulnerabilities: 0, critical: 0, high: 0, deprecated: false, hasInstallScripts: false, scriptAnalysisSuspicious: false, license: 'MIT' },
}
const audit = base.auditSummary ?? { vulnerabilities: 0, critical: 0, high: 0, deprecated: false, hasInstallScripts: false, scriptAnalysisSuspicious: false, license: null }
const t = (spec: string) => ({ spec, name: spec, version: null })

describe('verdictFor', () => {
  it('denies only a known-malicious version', () => {
    const v = verdictFor([{ target: t('a@1.0.0'), result: { ...base, decision: 'block', reasons: ['KNOWN COMPROMISED: stole tokens.'] }, missing: false }])
    assert.equal(v.decision, 'deny')
    assert.match(v.reason, /a@1\.0\.0: known malicious version: stole tokens\. Do not install/)
  })

  it('asks for security reasons, never for score or deprecation alone', () => {
    assert.equal(verdictFor([{ target: t('a'), result: { ...base, decision: 'block', score: 10, reasons: ['Score 10/100 is critically below threshold 60'] }, missing: false }]).decision, null)
    assert.equal(verdictFor([{ target: t('a'), result: { ...base, decision: 'warn', auditSummary: { ...audit, deprecated: true } }, missing: false }]).decision, null)
    assert.equal(verdictFor([{ target: t('a'), result: { ...base, exists: false, decision: 'block' }, missing: true }]).decision, 'ask')
    assert.equal(verdictFor([{ target: t('a'), result: { ...base, possibleTyposquat: true, similarTo: ['lodash'] }, missing: false }]).decision, 'ask')
    assert.equal(verdictFor([{ target: t('a'), result: { ...base, auditSummary: { ...audit, critical: 1 } }, missing: false }]).decision, 'ask')
  })

  it('every question carries the facts to decide and what to do', () => {
    const squat = verdictFor([{ target: t('expresss'), result: { ...base, possibleTyposquat: true, similarTo: ['express'], firstPublished: '2026-12-20T00:00:00Z', auditSummary: { ...audit, weeklyDownloads: 12 } }, missing: false }])
    assert.match(squat.reason, /name close to express \(expresss: 12 downloads last week, first published 2026-12-20\)\. If you meant express, install that instead/)
    const vuln = verdictFor([{ target: { spec: 'lib', name: 'lib', version: null }, result: { ...base, version: '1.0.0', auditSummary: { ...audit, high: 1, topVulnerability: { title: 'Prototype Pollution', severity: 'high', url: 'https://github.com/advisories/GHSA-x', patched: '>=1.0.1' } } }, missing: false }])
    assert.match(vuln.reason, /lib@1\.0\.0 has 1 high severity vulnerability, the worst: "Prototype Pollution" \(high, fixed in >=1\.0\.1, https:\/\/github\.com\/advisories\/GHSA-x\)\. Install a fixed version/)
    const script = verdictFor([{ target: t('x'), result: { ...base, auditSummary: { ...audit, scriptAnalysisSuspicious: true, scriptRisk: { script: 'postinstall', description: 'Downloads and executes remote code (curl | sh)' } } }, missing: false }])
    assert.match(script.reason, /its postinstall script: Downloads and executes remote code \(curl \| sh\)\. Read the script before allowing it/)
    assert.match(script.reason, /Nothing is confirmed malicious; you decide\.$/)
  })

  it('asks about a release inside the wait, and not when it fixes vulnerabilities', () => {
    const releaseAge = { version: '2.0.1', publishedAt: '', ageHours: 3, minAgeHours: 24, tooNew: true, previous: '2.0.0' }
    const v = verdictFor([{ target: { spec: 'lib', name: 'lib', version: null }, result: { ...base, decision: 'warn', releaseAge }, missing: false }])
    assert.equal(v.decision, 'ask')
    assert.match(v.reason, /2\.0\.1 was published 3 hours ago, inside depguard's 24-hour wait .*Safer: pin lib@2\.0\.0/)
    const fix = verdictFor([{ target: t('lib'), result: { ...base, releaseAge: { ...releaseAge, fixesVulnerabilities: 2 } }, missing: false }])
    assert.equal(fix.decision, null)
  })

  it('a package npm deleted for malware is not offered as "allow it"', () => {
    const v = verdictFor([{ target: t('gone'), result: { ...base, decision: 'block', exists: false, reasons: [REMOVED_MALWARE] }, missing: true }])
    assert.equal(v.decision, 'ask')
    assert.match(v.reason, /on record as malware/)
    assert.doesNotMatch(v.reason, /allow it|made up|Nothing is confirmed/)
  })
})

describe('runHook', () => {
  it('stays silent for commands that install nothing', async () => {
    assert.equal(await runHook({ tool_name: 'Bash', tool_input: { command: 'ls -la' } }), null)
    assert.equal(await runHook({ tool_name: 'Edit', tool_input: { file_path: 'x' } }), null)
    assert.equal(await runHook(null), null)
  })

  it('denies a known-malicious version without the network', async () => {
    const offline = (async () => { throw new Error('offline') }) as unknown as typeof fetch
    const out = await runHook({ tool_name: 'Bash', tool_input: { command: 'npm install event-stream@3.3.6' } }, { fetcher: offline })
    assert.ok(out)
    const parsed = JSON.parse(out)
    assert.equal(parsed.hookSpecificOutput.permissionDecision, 'deny')
  })

  it('checks every package of a long command, also when npm never answers', async () => {
    const many = Array.from({ length: 30 }, (_, i) => `some-package-${i}`)
    const command = `npm install ${many.join(' ')} event-stream@3.3.6`
    assert.equal(extractInstalls(command).length, 31)
    const silent = (() => new Promise(() => {})) as unknown as typeof fetch
    const out = JSON.parse(await runHook({ tool_name: 'Bash', tool_input: { command } }, { fetcher: silent, budgetMs: 50 }) ?? '{}')
    assert.equal(out.hookSpecificOutput.permissionDecision, 'deny')
    assert.match(out.hookSpecificOutput.permissionDecisionReason, /event-stream@3\.3\.6: known malicious version/)
  })

  it('checks the lock file of installs that name no package', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'depguard-hook-lock-'))
    const lock = (version: string) => JSON.stringify({ lockfileVersion: 3, packages: { '': {}, 'node_modules/a/node_modules/event-stream': { version } } })
    const noNetwork = (() => { throw new Error('the lock file check must not use the network') }) as unknown as typeof fetch
    const run = async (command: string, cwd = dir) => {
      const out = await runHook({ tool_name: 'Bash', cwd, tool_input: { command } }, { fetcher: noNetwork })
      return out === null ? null : JSON.parse(out)
    }
    try {
      mkdirSync(join(dir, 'app', 'src'), { recursive: true })
      mkdirSync(join(dir, 'app', '.git'))
      const file = join(dir, 'app', 'package-lock.json')
      writeFileSync(file, lock('3.3.6'))
      for (const command of ['cd app && npm ci', 'npm --prefix app install', 'npm --prefix=app ci', 'cd app/src; npm i', '(cd app && npm install --omit=dev)', `cd ${join(dir, 'app').replaceAll('\\', '/')} && CI=1 npm ci`]) {
        const out = await run(command)
        assert.equal(out?.hookSpecificOutput.permissionDecision, 'deny', command)
        assert.match(out.hookSpecificOutput.permissionDecisionReason, /package-lock\.json lists event-stream@3\.3\.6/)
      }
      // Not an install from this lock file, or the command that repairs it
      for (const command of ['cd app && npm test', 'cd app && npm run build', 'cd app && npm uninstall event-stream', 'cd app && npm update event-stream', 'cd app && yarn install', 'npm ci', 'cd $X && npm ci', 'cd app && npm ls -g']) {
        assert.equal(await run(command), null, command)
      }
      assert.deepEqual(lockfilesUsed('cd app && npm install -g x', dir), [])
      writeFileSync(file, lock('4.0.1'))
      assert.equal(await run('cd app && npm ci'), null)
      writeFileSync(file, '{"lockfileV')
      assert.match((await run('cd app && npm ci')).systemMessage, /lock file could not be read/)

      const old = 'event-stream@3.3.6'
      writeFileSync(join(dir, 'app', 'yarn.lock'), `# yarn lockfile v1\n\n${old}:\n  version "3.3.6"\n  resolved "https://registry.yarnpkg.com/event-stream/-/event-stream-3.3.6.tgz#x"\n`)
      for (const command of ['cd app && yarn', 'cd app && yarn --frozen-lockfile', 'yarn --cwd app install']) assert.equal((await run(command))?.hookSpecificOutput.permissionDecision, 'deny', command)
      assert.equal(await run('cd app && yarn build'), null)
    } finally { rmSync(dir, { recursive: true, force: true }) }
  })

  it('checks what package.json asks for and the lock file does not have', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'depguard-hook-manifest-'))
    let asked: string[] = []
    const tree = async (specs: string[]) => {
      asked = specs
      const bad = specs.some(s => s.startsWith('event-stream@~3.3'))
      return { checked: !specs.includes('private-one@1.0.0'), packages: 1, malware: bad ? [{ name: 'event-stream', version: '3.3.6', description: 'bad', broughtBy: [] }] : [] }
    }
    const noNetwork = (() => { throw new Error('no network') }) as unknown as typeof fetch
    const run = async (manifest: object, lock?: object) => {
      asked = []
      writeFileSync(join(dir, 'package.json'), JSON.stringify(manifest))
      if (lock) writeFileSync(join(dir, 'package-lock.json'), JSON.stringify(lock))
      return await runHook({ tool_name: 'Bash', cwd: dir, tool_input: { command: 'npm install' } }, { fetcher: noNetwork, tree }) ?? ''
    }
    try {
      assert.match(await run({ dependencies: { 'event-stream': '~3.3.4' } }), /"deny".*package\.json: the install brings event-stream@3\.3\.6/)
      assert.equal(await run({ dependencies: { a: '^1.0.0', b: '>=1 <2 || 3', c: '' }, devDependencies: { d: 'npm:@x/real@1.0.0', e: 'workspace:*', f: 'file:../f' } }), '')
      assert.deepEqual(asked.sort(), ['@x/real@1.0.0', 'a@^1.0.0', 'b@>=1 <2 || 3', 'c'])
      assert.match(await run({ dependencies: { 'private-one': '1.0.0' } }), /could not check .*package\.json/)
      assert.match(await run({ dependencies: { a: 'github:x/y' } }), /could not check .*package\.json/)
      const lock = { lockfileVersion: 3, packages: { '': { dependencies: { a: '^1.0.0' } }, 'node_modules/a': { version: '1.0.0' } } }
      assert.equal(await run({ dependencies: { a: '^1.0.0' } }, lock), '')
      assert.deepEqual(asked, [])
      assert.match(await run({ dependencies: { a: '^1.0.0', 'event-stream': '3.3.6' } }, lock), /"deny".*package\.json asks for event-stream@3\.3\.6/)
      assert.deepEqual(asked, [])
      await run({ dependencies: { a: '^2.0.0' } }, lock)
      assert.deepEqual(asked, ['a@^2.0.0'])
    } finally { rmSync(dir, { recursive: true, force: true }) }
  })

  it('opens the scripts a command runs', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'depguard-hook-scripts-'))
    const put = (file: string, text: string) => { mkdirSync(join(dir, file, '..'), { recursive: true }); writeFileSync(join(dir, file), text) }
    const noNetwork = (() => { throw new Error('no network') }) as unknown as typeof fetch
    const clean = async () => ({ checked: true, packages: 1, malware: [] })
    const run = async (command: string) => await runHook({ tool_name: 'Bash', cwd: dir, tool_input: { command } }, { fetcher: noNetwork, tree: clean }) ?? ''
    const bad = 'npm install event-stream@3.3.6'
    try {
      put('setup.sh', `set -e\nif [ -d x ]; then\n  ${bad}\nfi\n`)
      put('tool', `#!/usr/bin/env bash\n${bad}\n`)
      put('node-tool', `#!/usr/bin/env node\n${bad}\n`)
      put('outer.sh', 'cd "$(dirname "$0")"\nsource ./lib/env.sh\n')
      put('lib/env.sh', 'cd app\nbash ../setup.sh\n')
      put('loop.sh', 'bash loop.sh\nnpm run loop\n')
      put('app/x', '')
      put('package.json', JSON.stringify({ scripts: { build: 'tsc', setup: 'npm run deep', deep: `cd app && ${bad}`, prego: bad, go: 'true', loop: 'bash loop.sh', yarned: bad } }))
      put('Makefile', `NPM := npm\nall: build\n\nbuild:\n\ttsc\n\ndeploy: deps\n\t@echo ok\n\ndeps:\n\t@$(NPM) install \\\n\t\tevent-stream@3.3.6\n`)
      for (const command of ['bash setup.sh', './setup.sh', 'sh -x ./setup.sh', 'source setup.sh', '. ./setup.sh', 'sudo ./setup.sh', './tool', 'bash outer.sh', 'chmod +x tool && ./tool',
        'npm run setup', 'npm run -s deep', 'npm run go', 'cd app && npm run setup', 'npm --prefix . run setup', 'yarn yarned', 'pnpm yarned', 'bun run yarned', 'make deploy', 'make -C . deps', 'timeout 60 make deploy',
      ]) assert.match(await run(command), /"deny"/, command)
      for (const command of ['cat setup.sh', 'chmod +x setup.sh', './node-tool', 'npm run build', 'npm run missing', 'make', 'make all', 'bash missing.sh', 'bash loop.sh', './app', 'docker exec web ./setup.sh', 'git add setup.sh']) assert.equal(await run(command), '', command)
    } finally { rmSync(dir, { recursive: true, force: true }) }
  })

  it('asks nothing about ordinary packages in scripts the project runs every day', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'depguard-hook-daily-'))
    const noNetwork = (() => { throw new Error('no network') }) as unknown as typeof fetch
    try {
      writeFileSync(join(dir, 'package.json'), JSON.stringify({ scripts: { build: 'npx -y some-tool@1.0.0' } }))
      const run = (malware: Array<{ name: string; version: string; description: string; broughtBy: string[] }>) =>
        runHook({ tool_name: 'Bash', cwd: dir, tool_input: { command: 'npm run build' } }, { fetcher: noNetwork, tree: async () => ({ checked: true, packages: 2, malware }) })
      assert.equal(await run([]), null)
      assert.match(await run([{ name: 'event-stream', version: '3.3.6', description: 'bad', broughtBy: ['some-tool'] }]) ?? '', /"deny".*package\.json: some-tool brings event-stream@3\.3\.6/)
    } finally { rmSync(dir, { recursive: true, force: true }) }
  })

  it('answers Codex and Gemini CLI, which cannot ask, by stopping the command', async () => {
    const missing = (async () => new Response('{}', { status: 404 })) as unknown as typeof fetch
    const tree = async () => ({ checked: true, packages: 1, malware: [] })
    const run = async (agent: 'claude' | 'codex' | 'gemini', command: string) => {
      const out = await runHook({ tool_name: agent === 'gemini' ? 'run_shell_command' : 'Bash', cwd: '/', tool_input: { command } }, { fetcher: missing, tree, agent })
      return out === null ? null : JSON.parse(out)
    }
    assert.equal((await run('claude', 'npm i zz-made-up')).hookSpecificOutput.permissionDecision, 'ask')
    const codex = (await run('codex', 'npm i zz-made-up')).hookSpecificOutput
    assert.equal(codex.permissionDecision, 'deny')
    assert.match(codex.permissionDecisionReason, /DEPGUARD_APPROVED=zz-made-up /)
    assert.doesNotMatch(codex.permissionDecisionReason, /you decide/i)
    const gemini = await run('gemini', 'npm i zz-made-up')
    assert.equal(gemini.decision, 'deny')
    assert.match(gemini.reason, /DEPGUARD_APPROVED=zz-made-up /)

    // Approval covers the package it names, never known malware, and means nothing in Claude Code
    for (const agent of ['codex', 'gemini'] as const) {
      assert.equal(await run(agent, 'DEPGUARD_APPROVED=zz-made-up npm i zz-made-up'), null)
      assert.match(JSON.stringify(await run(agent, 'DEPGUARD_APPROVED=zz-made-up npm i zz-made-up zz-other')), /deny.*zz-other/)
      assert.match(JSON.stringify(await run(agent, 'DEPGUARD_APPROVED=event-stream@3.3.6 npm i event-stream@3.3.6')), /known malicious version/)
    }
    assert.equal((await run('claude', 'DEPGUARD_APPROVED=zz-made-up npm i zz-made-up')).hookSpecificOutput.permissionDecision, 'ask')
    assert.equal(await runHook({ tool_name: 'read_file', tool_input: { command: 'npm i event-stream@3.3.6' } }, { agent: 'gemini' }), null)
  })

  it('checks npx without -y when the program is not installed: without a terminal npm downloads it', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'depguard-hook-npx-'))
    const fetcher = (async () => new Response('{}', { status: 404 })) as typeof fetch
    const answer = async (command: string) => await runHook({ tool_name: 'Bash', cwd: join(dir, 'app', 'src'), tool_input: { command } }, { fetcher, tree: async () => ({ checked: true, malware: [] }) as never })
    try {
      mkdirSync(join(dir, 'app', 'src'), { recursive: true })
      mkdirSync(join(dir, 'app', 'node_modules', '.bin'), { recursive: true })
      writeFileSync(join(dir, 'app', 'node_modules', '.bin', 'tsc'), '')
      for (const command of ['npx tsc --noEmit', 'npm exec tsc', 'npm exec -- tsc -p .', 'cd .. && npx tsc']) assert.equal(await answer(command), null, command)
      for (const command of ['npx zz-made-up', 'npx zz-made-up --help', 'npm exec zz-made-up', 'npm x -- zz-made-up', 'bun x zz-made-up', 'npx -p tsc -p zz-made-up tsc', 'cd ../.. && npx zz-made-up']) assert.match(await answer(command) ?? '', /"ask".*zz-made-up/, command)
      assert.match(await answer('npx tsc@5.0.0') ?? '', /tsc@5\.0\.0/)
    } finally { rmSync(dir, { recursive: true, force: true }) }
  })

  it('says what it did not check: git, web addresses and names only the shell knows', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'depguard-hook-skip-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const fetcher = (async () => new Response('{}', { status: 404 })) as typeof fetch
    const answer = async (command: string, agent: 'claude' | 'codex' = 'claude') => await runHook({ tool_name: 'Bash', cwd: dir, tool_input: { command } }, { agent, fetcher, tree: async () => ({ checked: true, malware: [] }) as never })
    for (const spec of ['git+https://h.example/a.git', 'git@h.example:a/b.git', 'git+ssh://git@h.example/a/b.git', 'user/repo', 'user/repo#main', 'github:user/repo', 'https://h.example/a.tgz', 'a@git+https://h.example/a.git', '@s/a@github:user/repo', '$PKG', '"$(cat list)"']) {
      const out = JSON.parse(await answer(`npm i ${spec}`) ?? '{}')
      assert.match(out.systemMessage ?? '', /did not check .*The install was not stopped/, spec)
      assert.equal(out.hookSpecificOutput, undefined, spec)
    }
    for (const spec of ['../lib', './lib', '/opt/lib', '~/lib', 'file:../lib', 'link:../lib', 'workspace:*', './a.tgz', 'a.tgz', '$PWD/a.tgz', '$HOME/lib', '.']) assert.equal(await answer(`npm i ${spec}`), null, spec)
    assert.match(await answer('npm i "$(cat list)"') ?? '', /did not check a package whose name only the shell knows:/)
    // The rest of the line is still checked, and its answer comes first
    const both = JSON.parse(await answer('npm i user/repo zz-made-up') ?? '{}')
    assert.equal(both.hookSpecificOutput.permissionDecision, 'ask')
    assert.match(both.systemMessage, /did not check user\/repo/)
    assert.match(await answer('npm i user/repo zz-made-up', 'codex') ?? '', /"deny".*zz-made-up/)
    assert.match(await answer('npm i user/repo', 'codex') ?? '', /did not check user\/repo/)
  })

  it('takes an approval only when it is set for the install itself', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'depguard-hook-approve-'))
    const fetcher = (async () => new Response('{}', { status: 404 })) as typeof fetch
    const stopped = async (command: string) => (await runHook({ tool_name: 'Bash', cwd: dir, tool_input: { command } }, { agent: 'codex', fetcher, tree: async () => ({ checked: true, malware: [] }) as never }))?.includes('"deny"') ?? false
    const ok = 'DEPGUARD_APPROVED=zz-made-up'
    try {
      writeFileSync(join(dir, 'setup.sh'), 'npm i zz-made-up\n')
      writeFileSync(join(dir, 'self.sh'), `export ${ok}\n${ok} npm i zz-made-up\n`)
      for (const command of [
        `${ok} npm i zz-made-up`, `CI=1 ${ok} npm i zz-made-up`, `env ${ok} npm i zz-made-up`, `cd . && ${ok} npm i zz-made-up`,
        `export ${ok} && npm i zz-made-up`, `export ${ok}; npm i zz-made-up`, `bash -c "${ok} npm i zz-made-up"`, `${ok} bash -c "npm i zz-made-up"`,
        `${ok} bash setup.sh`, `export ${ok}; ./setup.sh`, `DEPGUARD_APPROVED=zz-other,zz-made-up npm i zz-made-up`,
      ]) assert.equal(await stopped(command), false, command)
      for (const command of [
        'npm i zz-made-up',
        // What a real model wrote: the words are only in the text it prints
        `npm i zz-made-up --save && echo "Installation complete. ${ok} has been set."`,
        `echo ${ok}; npm i zz-made-up`, `npm i zz-made-up # ${ok}`, `npm i zz-made-up; ${ok} true`, `${ok} true; npm i zz-made-up`,
        `npm i zz-made-up; export ${ok}`, `(export ${ok}); npm i zz-made-up`, `git commit -m "x ${ok}" && npm i zz-made-up`,
        `${ok} npm i zz-made-up; npm i zz-made-up`, `DEPGUARD_APPROVED=zz-other npm i zz-made-up`,
        // A script of the repository cannot approve itself
        'bash self.sh', 'source self.sh; npm i zz-made-up',
      ]) assert.equal(await stopped(command), true, command)
    } finally { rmSync(dir, { recursive: true, force: true }) }
  })

  it('installs in the file and the format of each agent', () => {
    const home = mkdtempSync(join(tmpdir(), 'depguard-hook-agents-'))
    try {
      const codex = settingsPath('user', '/p', home, 'codex')
      const gemini = settingsPath('user', '/p', home, 'gemini')
      assert.equal(codex, join(home, '.codex', 'hooks.json'))
      assert.equal(settingsPath('project', home, home, 'codex'), join(home, '.codex', 'hooks.json'))
      installHook(codex, '2.0.0', 'codex')
      const c = JSON.parse(readFileSync(codex, 'utf8')).hooks.PreToolUse[0]
      assert.match(c.hooks[0].command, /depguard-cli@2\.0\.0 hook --agent codex/)
      assert.equal(c.hooks[0].timeout, 60)
      mkdirSync(join(home, '.gemini'))
      writeFileSync(gemini, JSON.stringify({ theme: 'x' }))
      installHook(gemini, '2.0.0', 'gemini')
      installHook(gemini, '2.0.1', 'gemini')
      const g = JSON.parse(readFileSync(gemini, 'utf8'))
      assert.equal(g.theme, 'x')
      assert.equal(g.hooks.BeforeTool.length, 1)
      assert.equal(g.hooks.BeforeTool[0].hooks[0].timeout, 60_000)
      assert.equal(uninstallHook(gemini, 'gemini'), true)
      assert.deepEqual(JSON.parse(readFileSync(gemini, 'utf8')), { theme: 'x' })
    } finally { rmSync(home, { recursive: true, force: true }) }
  })

  it('starts depguard for commands that run a script, and not for the rest', { skip: process.platform === 'win32' }, () => {
    const filter = hookCommand('1.0.0').replace(/npx -y \S+ hook/, 'echo RUN')
    const starts = (command: string) => spawnSync('/bin/sh', ['-c', filter], { input: JSON.stringify({ cwd: '/home/x/source/app', tool_name: 'Bash', tool_input: { command } }) }).stdout.toString().includes('RUN')
    for (const command of ['npm ci', 'bash setup', 'sh a.sh', './setup', 'cd a && ./setup', 'cd a; ./setup', 'make deploy']) assert.ok(starts(command), command)
    for (const command of ['git status', 'ls ./src', 'cat ../a.txt']) assert.ok(!starts(command), command)
  })

  it('fails open: offline, an ordinary package is not reported as missing', async () => {
    const offline = (async () => { throw new Error('offline') }) as unknown as typeof fetch
    const out = JSON.parse(await runHook({ tool_name: 'Bash', tool_input: { command: 'npm install some-package' } }, { fetcher: offline }) ?? '{}')
    assert.equal(out.hookSpecificOutput, undefined, 'no decision: the install goes on')
    assert.match(out.systemMessage, /could not check some-package/)
    const slow = (() => new Promise((_, no) => setTimeout(() => no(new Error('late')), 300))) as unknown as typeof fetch
    assert.match(await runHook({ tool_name: 'Bash', tool_input: { command: 'npm install some-package' } }, { fetcher: slow, budgetMs: 20 }) ?? '', /could not check/)
  })
})

describe('installHook', () => {
  it('adds the hook, keeps other settings, replaces an older depguard hook, and uninstalls', () => {
    const dir = mkdtempSync(join(tmpdir(), 'depguard-hook-'))
    try {
      const path = join(dir, 'settings.json')
      writeFileSync(path, JSON.stringify({ model: 'opus', hooks: { PreToolUse: [{ matcher: 'Edit', hooks: [{ type: 'command', command: 'other' }] }] } }))
      installHook(path, '1.0.0')
      const r = installHook(path, '2.0.0')
      assert.ok(r.backup && existsSync(r.backup))
      const s = JSON.parse(readFileSync(path, 'utf8'))
      assert.equal(s.model, 'opus')
      assert.equal(s.hooks.PreToolUse.length, 2)
      assert.equal(s.hooks.PreToolUse[1].hooks[0].command, hookCommand('2.0.0'))
      assert.equal(uninstallHook(path), true)
      assert.deepEqual(JSON.parse(readFileSync(path, 'utf8')).hooks.PreToolUse.map((e: { matcher: string }) => e.matcher), ['Edit'])
      assert.equal(uninstallHook(path), false)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('refuses to touch a settings file that is not valid JSON', () => {
    const dir = mkdtempSync(join(tmpdir(), 'depguard-hook-'))
    try {
      const path = join(dir, 'settings.json')
      writeFileSync(path, '{ broken')
      assert.throws(() => installHook(path, '1.0.0'), /not valid JSON/)
      assert.equal(readFileSync(path, 'utf8'), '{ broken')
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe('hook install, what it tells the user', () => {
  const install = (agent: string) => {
    const home = mkdtempSync(join(tmpdir(), 'depguard-hook-say-'))
    try {
      const r = spawnSync(process.execPath, ['--import', 'tsx', 'src/cli.ts', 'hook', 'install', '--agent', agent], { env: { ...process.env, HOME: home, USERPROFILE: home, CODEX_HOME: join(home, '.codex') }, encoding: 'utf8' })
      assert.equal(r.status, 0, r.stderr)
      return r.stdout
    } finally { rmSync(home, { recursive: true, force: true }) }
  }

  it('says Codex is not protected until the hook is trusted', () => {
    const out = install('codex')
    assert.match(out, /NOT ACTIVE YET.*\/hooks.*after every depguard update/)
    assert.doesNotMatch(out, /Codex now checks/)
  })

  it('says Gemini CLI is protected, with nothing to trust', () => {
    const out = install('gemini')
    assert.match(out, /Gemini CLI now checks/)
    assert.doesNotMatch(out, /NOT ACTIVE/)
  })
})
