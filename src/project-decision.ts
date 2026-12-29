/**
 * allow / warn / block for installing a whole project from its lock file. Only known malware
 * blocks. A suspicious install script, or something that was not checked, warns.
 *
 * Vulnerabilities do not change the answer, unlike in `guard`: the project already uses those
 * versions, so stopping the install fixes nothing. On 44 real projects, 39 had a critical or
 * high one, and a question at every install is a question nobody reads. They are always the
 * first thing said, and the exit code of `audit-project` still fails a build.
 */
import { getCompromisedIncidents } from './advisory-db.js'
import type { BulkAuditReport } from './bulk.js'
import type { GuardDecision } from './types.js'

const NOTHING_FOUND = 'No known malware and no critical or high vulnerabilities found'

const list = (names: string[]) => `${names.slice(0, 5).join(', ')}${names.length > 5 ? ` and ${names.length - 5} more` : ''}`

/** `installed`: every copy in the lock file. Empty when there was none to read. */
export function projectDecision(
  report: BulkAuditReport,
  installed: Array<{ name: string; version: string }>,
  hasDependencies: boolean,
): { decision: GuardDecision; reasons: string[] } {
  const reasons: string[] = []
  const audited = [...report.results, ...(report.packageManagerAudit ? [report.packageManagerAudit] : [])]

  const malware = new Map<string, string>()
  for (const { name, version } of [...audited, ...installed]) {
    const incident = getCompromisedIncidents(name, version)[0]
    if (incident) malware.set(`${name}@${version}`, incident.description)
  }
  if (malware.size) {
    for (const [spec, description] of [...malware].slice(0, 5)) reasons.push(`KNOWN COMPROMISED: ${spec}: ${description}`)
    if (malware.size > 5) reasons.push(`${malware.size - 5} more known malicious versions`)
  }

  let doubt = false
  let vulnerable = ''
  const { critical, high } = report.summary
  const extra = report.packageManagerAudit?.vulnerabilities
  const serious = critical + high + (extra ? extra.critical + extra.high : 0)
  if (serious > 0 && !malware.size) {
    vulnerable = `${serious} critical or high ${serious === 1 ? 'vulnerability' : 'vulnerabilities'} in the versions this project uses. Installing does not fix or worsen them: tell the user`
  }
  const scripts = audited.filter(r => r.scriptAnalysis.suspicious).map(r => `${r.name}@${r.version}`)
  if (scripts.length) {
    doubt = true
    reasons.push(`Suspicious install scripts: ${list(scripts)}`)
  }

  const unchecked = [...new Set([...report.unchecked ?? [], ...(report.packageManagerAudit?.unchecked ? [report.packageManagerAudit.name] : [])])]
  if (unchecked.length) {
    doubt = true
    reasons.push(`Not checked, npm did not answer or the malware list is missing: ${list(unchecked)}`)
  }
  if (report.unreadableLockfile) {
    doubt = true
    reasons.push(`Not checked: ${report.unreadableLockfile} could not be read`)
  } else if (!installed.length && hasDependencies) {
    doubt = true
    reasons.push('Not checked: there is no lock file, so nobody knows which versions an install would bring')
  }
  if (report.notFound?.length) {
    // In a lock file, a name npm does not have is usually a private package. Without one it may be made up.
    if (!installed.length) doubt = true
    reasons.push(`Not checked, not on the public npm registry: ${list(report.notFound)}`)
  }

  const decision = malware.size ? 'block' : doubt ? 'warn' : 'allow'
  if (vulnerable) reasons.unshift(vulnerable, ...(decision === 'allow' ? ['No known malware found'] : []))
  else if (decision === 'allow') reasons.unshift(NOTHING_FOUND)
  return { decision, reasons }
}
