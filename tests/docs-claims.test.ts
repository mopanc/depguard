/** Numbers in the README, the docs and the site must match the code. */
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { getDBSize } from '../src/advisory-db.js'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const read = (file: string) => readFileSync(join(root, file), 'utf8')
const site = read('docs/index.html')
/** The site without its changelog, whose old entries keep the numbers of their day. */
const changelog = site.indexOf('data-page="changelog"')
const current = site.slice(0, changelog) + site.slice(site.indexOf('data-page="', changelog + 20))
const pages = { 'docs/index.html': current, ...Object.fromEntries(['README.md', 'docs/REFERENCE.md', 'docs/llms.txt', 'docs/AGENT-SKILL.md', 'src/commands.ts', 'package.json', 'server.json', 'docs/attacks.html'].map(f => [f, read(f)])) }

const mcp = read('src/mcp.ts')
const tools = [...mcp.slice(mcp.indexOf('const TOOLS = [')).matchAll(/^ {4}name: '(depguard_\w+)'/gm)].map(m => m[1])
const core = mcp.slice(mcp.indexOf('export const CORE_TOOLS')).split('])')[0].match(/depguard_\w+/g) ?? []

describe('claims in the docs', () => {
  it('finds the changelog and the tools it compares with', () => {
    assert.ok(changelog > 0)
    assert.ok(tools.length > core.length && core.length > 0)
  })

  it('say how many MCP tools there are', () => {
    for (const [file, text] of Object.entries(pages)) {
      for (const m of text.matchAll(/\b(\d+)(?: \[MCP\]\([^)]*\))? tools\b(?! listed)|--all-tools`? (?:to list all|lists) (\d+)/g)) assert.equal(Number(m[1] ?? m[2]), tools.length, `${file}: "${m[0]}"`)
      for (const m of text.matchAll(/\b(\d+) (?:security tools|tools listed)/g)) assert.equal(Number(m[1]), core.length, `${file}: "${m[0]}"`)
      for (const m of text.matchAll(/other (\d+) stay callable|(\d+) more callable/g)) assert.equal(Number(m[1] ?? m[2]), tools.length - core.length, `${file}: "${m[0]}"`)
    }
  })

  it('do not claim more malicious packages than the database has', () => {
    let found = 0
    for (const [file, text] of Object.entries(pages)) {
      for (const m of text.matchAll(/\b(\d{3},\d{3})\+/g)) {
        found++
        const claimed = Number(m[1].replace(',', ''))
        assert.ok(claimed <= getDBSize() && claimed > getDBSize() * 0.9, `${file}: "${m[0]}", the database has ${getDBSize()}`)
      }
    }
    assert.ok(found > 0)
  })

  it('say how many attacks the attacks page explains', () => {
    const count = [...pages['docs/attacks.html'].matchAll(/class="atk"/g)].length
    const words = ['zero', 'one', 'two', 'three', 'four', 'five', 'six', 'seven', 'eight', 'nine', 'ten', 'eleven', 'twelve']
    assert.match(pages['docs/attacks.html'], new RegExp(`These are ${words[count]} ways`))
  })

  it('never tell people to start the MCP server without a version', () => {
    for (const [file, text] of Object.entries(pages)) assert.doesNotMatch(text, /depguard-cli(?:<[^>]+>|["',\s])*--mcp\b/, file)
  })
})
