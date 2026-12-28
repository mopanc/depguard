#!/usr/bin/env node
/**
 * Writes the Claude Code plugin (plugin/) for the version in package.json:
 * the install hook and the MCP server, both pinned to that exact npm version.
 * Also writes that version in the setup instructions of the README, the docs and the site.
 *
 *   node scripts/sync-plugin.mjs           write the files
 *   node scripts/sync-plugin.mjs --check   exit 1 if they are out of date
 *
 * Run at every release, next to the other version bumps. `npm run check`
 * runs --check, so a forgotten bump fails CI instead of shipping a plugin
 * that starts an older depguard.
 */
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'))
const v = pkg.version

// Same command `depguard-cli hook install` writes (src/hook.ts hookCommand): plain sh
// skips commands that cannot install anything, so most Bash calls never start Node.
const hookCommand = `/bin/sh -c 'i=$(cat); case "$i" in *npm*|*npx*|*yarn*|*bun*|*.sh*|*make*|*bash*|*\\"./*|*\\&\\ ./*|*\\;\\ ./*) printf "%s" "$i" | npx -y depguard-cli@${v} hook ;; esac'`

const json = o => JSON.stringify(o, null, 2) + '\n'

export const files = {
  'plugin/.claude-plugin/plugin.json': json({
    name: 'depguard',
    version: v,
    description: 'Checks every npm, pnpm, yarn and bun install before Claude Code runs it (known malware is denied, risky packages ask first), and adds the depguard MCP tools: was this machine hit, MCP server audit, pre-install guard.',
    author: { name: 'Jorge Morais', url: 'https://jorgemopanc.com' },
    homepage: 'https://depguard.dev',
    repository: 'https://github.com/mopanc/depguard',
    license: 'Apache-2.0',
    keywords: ['security', 'npm', 'supply-chain', 'malware', 'hook', 'mcp'],
  }),
  'plugin/hooks/hooks.json': json({
    hooks: {
      PreToolUse: [{ matcher: 'Bash', hooks: [{ type: 'command', command: hookCommand, timeout: 60 }] }],
    },
  }),
  'plugin/.mcp.json': json({
    mcpServers: {
      // DEPGUARD_PLUGIN: the plugin already brings the hook, so the server never suggests installing it.
      depguard: { command: 'npx', args: ['-y', `depguard-cli@${v}`, '--mcp'], env: { DEPGUARD_PLUGIN: '1' } },
    },
  }),
  '.claude-plugin/marketplace.json': json({
    name: 'depguard',
    owner: { name: 'Jorge Morais', url: 'https://github.com/mopanc' },
    plugins: [{
      name: 'depguard',
      source: './plugin',
      description: 'npm supply-chain protection for Claude Code: every install checked before it runs, plus the depguard MCP tools.',
      version: v,
    }],
  }),
}

// Our own `mcp` command warns about servers started without a version, so the setup
// instructions carry one. Changelog entries are history and are left alone.
const PINNED = /(depguard-cli)(?:@\d+\.\d+\.\d+)?(?=(?:<[^>]+>|["',\s])*--mcp\b)|(npx -y depguard-cli)(?:@\d+\.\d+\.\d+)?(?= (?:exposure|check|audit-workspace|audit-project)\b)/g
export const pinVersion = text => text.replace(PINNED, (_, a, b) => `${a ?? b}@${v}`)
for (const path of ['README.md', 'docs/AGENT-SKILL.md', 'docs/REFERENCE.md', 'docs/llms.txt', 'docs/index.html']) {
  files[path] = pinVersion(readFileSync(join(root, path), 'utf8'))
}

const isMain = process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]
if (isMain) {
  const check = process.argv.includes('--check')
  const stale = []
  for (const [path, body] of Object.entries(files)) {
    const full = join(root, path)
    let current = null
    try { current = readFileSync(full, 'utf8') } catch { /* missing */ }
    if (current === body) continue
    if (check) stale.push(path)
    else {
      mkdirSync(dirname(full), { recursive: true })
      writeFileSync(full, body)
      console.log(`wrote ${path}`)
    }
  }
  if (check && stale.length) {
    console.error(`these files are not for ${v}: ${stale.join(', ')}. Run: node scripts/sync-plugin.mjs`)
    process.exit(1)
  }
  if (check) console.log(`sync-plugin: OK (${v})`)
}
