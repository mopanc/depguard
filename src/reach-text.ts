/** Plain-text output of `depguard reach`. Pure functions, so what users read is tested. */

import type { PackageReach, ReachContext, ReachReport } from './reach.js'
import type { AccountCredential, EnvSecret, SecretKind } from './secrets.js'

const LABEL: Record<ReachContext, string> = { app: 'APP    ', browser: 'BROWSER', tools: 'TOOLS  ' }
const KIND: Record<SecretKind, string> = {
  publishing: 'publishing', cloud: 'cloud', payment: 'payment', database: 'database', signing: 'signing', encryption: 'encryption', 'api-key': 'API keys',
}
const ORDER: SecretKind[] = ['publishing', 'cloud', 'payment', 'database', 'api-key', 'signing', 'encryption']

const n = (x: number) => x.toLocaleString('en-US')
const plural = (x: number, one: string) => `${n(x)} ${one}${x === 1 ? '' : 's'}`

/** "payment (1), database (2)" */
export function kindCounts(secrets: EnvSecret[]): string {
  return ORDER.flatMap(k => {
    const c = secrets.filter(s => s.kind === k).length
    return c ? [`${KIND[k]} (${c})`] : []
  }).join(', ')
}

/** Long import chains keep both ends, which say where it starts and who brings it in. */
function chain(path: string[]): string {
  return (path.length > 5 ? [...path.slice(0, 2), '...', ...path.slice(-2)] : path).join(' > ')
}

function readable(r: ReachReport): string[] {
  const lines = ['  On the machine that runs it, it could read:']
  const files = [...new Set(r.secrets.map(s => s.file))]
  for (const f of files) {
    const list = r.secrets.filter(s => s.file === f)
    lines.push(`    ${f}: ${plural(list.length, 'secret')}: ${kindCounts(list)}`)
  }
  if (!files.length) lines.push('    No secrets found in .env files of this project')
  lines.push(r.account.length
    ? `    Your account: ${r.account.map(a => `${a.label} (${a.path})`).join(', ')}`
    : '    No well-known credential files found in your home folder')
  lines.push('    Every other file your account can read, other projects included')
  lines.push('  Not visible from here: secrets set in your hosting, your CI or your shell.')
  return lines
}

const BROWSER_LINE = '  In the BROWSER it would run for the users of your app: it could read the pages and what they type, not your server secrets.'

function installLine(r: ReachReport): string {
  if (r.installScripts.run === 'no') return '  INSTALL  no: install scripts are blocked in this project'
  if (r.installScripts.run === 'yes') return '  INSTALL  yes: a new release can add an install script, and this project would run it (see: depguard-cli check)'
  return `  INSTALL  not known: ${r.installScripts.fact}`
}

function packageBlock(r: ReachReport, m: PackageReach): string[] {
  const lines = [`  ${m.name} ${m.version}`, '', '  If a release of this package were malicious, it would run at:', installLine(r)]
  for (const x of m.runsIn) lines.push(`  ${LABEL[x.context]}  ${chain(x.path)}`)
  if (m.runsIn.length === 0) lines.push('  No import path found. It can still be loaded by a framework or a plugin, so treat it as able to run anywhere.')
  lines.push('')
  return lines
}

export function formatReach(r: ReachReport): string {
  const out = ['', `depguard reach: ${r.root}`, '']
  if (r.query) {
    const asked = `${r.query.name}${r.query.version ? `@${r.query.version}` : ''}`
    if (r.query.matches.length === 0) {
      out.push(`  ${asked} was not found among the ${plural(r.stats.packages, 'installed package')} of this project.`)
      for (const note of r.notes) out.push(`  Note: ${note}`)
      return [...out, ''].join('\n')
    }
    for (const m of r.query.matches) out.push(...packageBlock(r, m))
    if (r.query.matches.some(m => m.runsIn.some(x => x.context === 'browser'))) out.push(BROWSER_LINE)
    out.push(...readable(r), '')
    out.push(`  This says nothing about ${r.query.name} itself. It is what a hijacked release would get.`)
  } else {
    const { stats } = r
    out.push(`  ${plural(stats.packages, 'installed package')}. If any of them were hijacked, it would run at:`)
    out.push(installLine(r))
    out.push(`  APP      ${n(stats.app)} can load in your application`)
    out.push(`  BROWSER  ${n(stats.browser)} can ship to your users`)
    out.push(`  TOOLS    ${n(stats.tools)} can run in build, test and lint commands`)
    if (stats.noPathFound) out.push(`  UNKNOWN  ${n(stats.noPathFound)} with no import path found; a framework or a plugin may still load them`)
    out.push('  One package can be in several places.', '', ...readable(r), '')
    out.push('  Ask about one package: depguard-cli reach <package>')
  }
  for (const note of r.notes) out.push(`  Note: ${note}`)
  out.push('  Names only: no secret value was shown or sent anywhere.', '')
  return out.join('\n')
}

/**
 * The report for an AI model: where it would run and the import paths, with secrets as kinds and
 * counts per file. The names of variables stay on the machine.
 */
export function reachForModel(r: ReachReport) {
  const files = [...new Set(r.secrets.map(s => s.file))]
  return {
    ...r,
    secrets: files.map(file => ({ file, kinds: kindCounts(r.secrets.filter(s => s.file === file)) })),
    note: 'A hypothesis, not a finding: what a hijacked release would get. It says nothing about the package itself. An empty runsIn means no import path was found, not that the package is unreachable.',
  }
}

/**
 * Credentials to replace after an incident, in order: first what lets the attack spread to
 * others, then cloud, money and data. Only what exists here is listed. With `names` false the
 * variable names stay out, for answers that go to an AI model.
 */
export function rotationSteps(account: AccountCredential[], secrets: EnvSecret[], names = true): string[] {
  const acc = (...labels: string[]) => account.filter(a => labels.includes(a.label)).map(a => `${a.label} (${a.path})`)
  const env = (...kinds: SecretKind[]) => kinds.flatMap(k => {
    const list = [...new Set(secrets.filter(s => s.kind === k).map(s => s.name))]
    if (!list.length) return []
    return [names ? list.join(', ') : plural(list.length, `${KIND[k].replace(/s$/, '')} variable`) + ' in .env files']
  })
  const step = (title: string, items: string[], extra = '') => items.length ? [`${title}: ${items.join(', ')}.${extra}`] : []
  return [
    ...step('Revoke first what could spread the attack', [...acc('npm token', 'GitHub CLI', 'Git passwords', 'SSH keys', '.netrc logins'), ...env('publishing')]),
    ...step('Then cloud access', [...acc('AWS', 'Google Cloud', 'Azure', 'Kubernetes', 'Docker'), ...env('cloud')]),
    ...step('Then money, data and other services', env('payment', 'database', 'api-key')),
    ...step('Then signing keys', env('signing'), ' Changing them signs your users out.'),
    ...step('Encryption keys need a plan', env('encryption'), ' Re-encrypt the data they protect before dropping the old key, or it cannot be read again.'),
  ]
}
