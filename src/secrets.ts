/**
 * Which credentials exist here, by name and kind. Never by value.
 *
 * Used by `reach` to say what code running in a project could read. Two sources:
 *
 *   1. `.env` files of the project: only the variable NAME leaves this module. The value is
 *      looked at once, in memory, to skip empty and placeholder entries.
 *   2. Well-known credential files of the user account: only whether they exist.
 */

import { existsSync, readFileSync, readdirSync } from 'node:fs'
import { join, relative } from 'node:path'

export type SecretKind = 'publishing' | 'cloud' | 'payment' | 'database' | 'signing' | 'encryption' | 'api-key'

export interface EnvSecret {
  name: string
  kind: SecretKind
  /** Path of the .env file, relative to the project. */
  file: string
}

export interface AccountCredential {
  label: string
  /** Shown to the user, always starting with ~ */
  path: string
}

/** Last words that make a name a setting, not a secret: TOKEN_TTL, API_KEY_NAME. */
const SETTING_WORD = new Set([
  'ttl', 'expiry', 'expires', 'expiration', 'in', 'lifetime', 'issuer', 'audience', 'enabled', 'disabled',
  'length', 'name', 'host', 'port', 'algorithm', 'alg', 'limit', 'count', 'prefix', 'header', 'url', 'uri', 'endpoint', 'path', 'file',
])
const SECRET_WORD = new Set([
  'key', 'keys', 'apikey', 'secret', 'secrets', 'token', 'tokens', 'pass', 'password', 'passwd', 'passphrase', 'pwd', 'pat', 'credential', 'credentials',
])
const DATABASE = /^(database|db|mongo|mongodb|postgres|postgresql|pg|pgpassword|mysql|mariadb|redis|mssql|supabase|neon|turso|planetscale)$/
const CONNECTION = new Set(['url', 'uri', 'dsn'])
/** Bundled into the browser on purpose by the framework, so not a secret. */
const PUBLIC_PREFIX = /^(NEXT_PUBLIC|VITE|REACT_APP|NUXT_PUBLIC|PUBLIC|EXPO_PUBLIC|GATSBY)_/

/** The kind of secret a variable name announces, or null when it does not look like one. */
export function secretKind(name: string): SecretKind | null {
  if (PUBLIC_PREFIX.test(name)) return null
  const words = name.toLowerCase().split(/[_\-.]+/).filter(Boolean)
  if (words.length === 0 || words.includes('publishable') || (words.includes('public') && words.includes('key'))) return null
  const last = words[words.length - 1]
  const has = (...w: string[]) => w.some(x => words.includes(x))

  if (words.some(w => DATABASE.test(w)) && (CONNECTION.has(last) || last === 'pgpassword' || (words.some(w => SECRET_WORD.has(w)) && !SETTING_WORD.has(last)))) return 'database'
  if (!words.some(w => SECRET_WORD.has(w)) || SETTING_WORD.has(last)) return null
  if (has('stripe', 'paypal', 'adyen', 'mollie', 'braintree', 'square', 'eupago', 'ifthenpay', 'easypay', 'redsys', 'klarna')) return 'payment'
  if (has('npm', 'github', 'gh', 'gitlab', 'bitbucket')) return 'publishing'
  if (has('aws', 'azure', 'gcp', 'gcloud', 'cloudflare', 's3', 'r2', 'vercel', 'netlify', 'digitalocean', 'heroku')) return 'cloud'
  if (has('encryption', 'encrypt', 'cipher', 'master', 'kms') || name.toUpperCase() === 'APP_KEY') return 'encryption'
  if (has('jwt', 'session', 'cookie', 'signing', 'auth', 'nextauth', 'private')) return 'signing'
  return 'api-key'
}

const isTemplate = (file: string) => /(example|sample|template|dist|defaults?)$/i.test(file)
const isPlaceholder = (v: string) => v === '' || /^(<.*>|your[-_ ].*|x{4,}|\*+|changeme|change[-_]me.*|todo|placeholder|\.\.\.)$/i.test(v)

/** Secret names in the .env files directly inside each folder. */
export function readEnvSecrets(root: string, dirs: string[] = [root]): EnvSecret[] {
  const out: EnvSecret[] = []
  const seen = new Set<string>()
  for (const dir of new Set(dirs)) {
    let files: string[]
    try { files = readdirSync(dir).filter(f => /^\.env(\.|$)/.test(f) && !isTemplate(f)) } catch { continue }
    for (const f of files.sort()) {
      let text: string
      try { text = readFileSync(join(dir, f), 'utf8') } catch { continue }
      const file = relative(root, join(dir, f)) || f
      for (const line of text.split(/\r?\n/)) {
        const m = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*=\s*(.*)$/.exec(line)
        if (!m) continue
        const kind = secretKind(m[1])
        if (!kind || isPlaceholder(m[2].trim().replace(/^["']|["']$/g, ''))) continue
        const key = `${file}\0${m[1]}`
        if (seen.has(key)) continue
        seen.add(key)
        out.push({ name: m[1], kind, file })
      }
    }
  }
  return out
}

/** Credential files that exist in the home folder. Nothing in them is reported. */
export function accountCredentials(home: string): AccountCredential[] {
  const out: AccountCredential[] = []
  const at = (...p: string[]) => join(home, ...p)
  const add = (label: string, path: string, found: boolean) => { if (found) out.push({ label, path }) }

  let npmToken = false
  try { npmToken = /_auth(Token)?\s*=|_password\s*=/.test(readFileSync(at('.npmrc'), 'utf8')) } catch { /* none */ }
  add('npm token', '~/.npmrc', npmToken)
  add('GitHub CLI', '~/.config/gh', existsSync(at('.config', 'gh', 'hosts.yml')))
  add('Git passwords', '~/.git-credentials', existsSync(at('.git-credentials')))
  let sshKey = false
  try { sshKey = readdirSync(at('.ssh')).some(f => existsSync(at('.ssh', `${f}.pub`)) || /^id_[a-z0-9_]+$/i.test(f)) } catch { /* none */ }
  add('SSH keys', '~/.ssh', sshKey)
  add('AWS', '~/.aws', existsSync(at('.aws', 'credentials')) || existsSync(at('.aws', 'sso', 'cache')))
  add('Google Cloud', '~/.config/gcloud', existsSync(at('.config', 'gcloud', 'credentials.db')) || existsSync(at('.config', 'gcloud', 'application_default_credentials.json')))
  add('Azure', '~/.azure', existsSync(at('.azure')))
  add('Kubernetes', '~/.kube/config', existsSync(at('.kube', 'config')))
  add('Docker', '~/.docker/config.json', existsSync(at('.docker', 'config.json')))
  add('.netrc logins', '~/.netrc', existsSync(at('.netrc')))
  return out
}
