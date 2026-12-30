#!/usr/bin/env node

/**
 * MCP (Model Context Protocol) server for depguard.
 *
 * Exposes depguard functions as MCP tools over stdio transport.
 * Protocol: JSON-RPC 2.0 over stdin/stdout (one JSON object per line).
 *
 * Zero dependencies — implements the MCP subset needed for tool serving.
 */

import { statSync } from 'node:fs'
import { cleanupDiskCache } from './disk-cache.js'
import { audit } from './audit.js'
import { auditBulk, auditProject } from './bulk.js'
import { remediate } from './remediate.js'
import { search } from './search.js'
import { score } from './scorer.js'
import { shouldUse } from './advisor.js'
import { guardInstall, verify } from './guard.js'
import { sweep } from './sweep.js'
import { auditTransitive } from './transitive.js'
import { review } from './review.js'
import { generateSBOM } from './sbom.js'
import { auditWorkspace } from './workspace-audit.js'
import { scanExposure } from './exposure.js'
import { analyzeReach } from './reach.js'
import { reachForModel } from './reach-text.js'
import { auditMcpServers } from './mcp-audit.js'
import { scoreFromReport } from './scorer.js'
import { calculateSavings } from './tokens.js'
import { printStatsBanner, recordCall, setVersion } from './stats.js'
import { DEPGUARD_VERSION } from './version.js'
import { initAdvisoryUpdates } from './advisory-db.js'
import { hookTip, isClaudeCodeClient, isHookInstalled } from './hook.js'

const SERVER_INFO = {
  name: 'depguard',
  title: 'depguard',
  version: DEPGUARD_VERSION,
}

/** Protocol versions this server speaks, newest first. The client's version is echoed when supported. */
export const SUPPORTED_PROTOCOL_VERSIONS = ['2025-06-18', '2025-03-26', '2024-11-05']

/**
 * Sent once in the initialize result (MCP 2025-03-26+), so clients can add it to the
 * agent's context. This is the place for usage policy, not each tool description.
 */
export const SERVER_INSTRUCTIONS = [
  'Call depguard_guard before installing any npm package; on warn or block, tell the user first.',
  'All tools are read-only.',
  'Also callable, unlisted to save context: depguard_audit, depguard_remediate, depguard_audit_deep, depguard_sweep, depguard_review, depguard_score, depguard_verify, depguard_search, depguard_audit_bulk, depguard_sbom, depguard_reach (all take name or path).',
].join('\n')

/** Tools that only read the local disk (no network). */
const LOCAL_TOOLS = new Set(['depguard_review', 'depguard_sweep', 'depguard_audit_workspace', 'depguard_exposure', 'depguard_reach'])
// depguard_mcp_audit reads local configs but also asks npm and the MCP Registry: open-world.

const TOOL_TITLES: Record<string, string> = {
  depguard_guard: 'Check a package before installing',
  depguard_should_use: 'Pick a package (or none) for a task',
  depguard_review: 'Review code changes for leftovers',
  depguard_audit: 'Audit one package',
  depguard_audit_project: 'Audit a project',
  depguard_remediate: 'Plan vulnerability fixes',
  depguard_audit_deep: 'Audit a dependency tree',
  depguard_sweep: 'Find unused dependencies',
  depguard_score: 'Score a package',
  depguard_verify: 'Verify a package name exists',
  depguard_search: 'Search npm by quality',
  depguard_audit_bulk: 'Audit several packages',
  depguard_sbom: 'Generate a CycloneDX SBOM',
  depguard_audit_workspace: 'Check a cloned repo before opening it',
  depguard_exposure: 'Was this machine hit?',
  depguard_reach: 'Where would a hijacked package run?',
  depguard_mcp_audit: 'Check the MCP servers on this machine',
}

// Descriptions are kept short on purpose: the whole list is sent to the model in every
// session, so each word here is paid for on every conversation, used or not.
const LIC = { type: 'string', description: 'Project license (default MIT)' }
const PKGJSON = { type: 'string', description: 'Absolute path to package.json' }
const DEV = { type: 'boolean', description: 'Include devDependencies' }

const TOOLS = [
  {
    name: 'depguard_guard',
    description: 'Call before npm/yarn/pnpm/bun install or add of any package, requested or chosen by you. Checks it exists, typosquats, malware, vulnerabilities, unusual or under-24h-old release. Returns allow/warn/block; on warn or block, tell the user before installing.',
    inputSchema: {
      type: 'object' as const,
      properties: {
        name: { type: 'string', description: 'Package, optionally @version' },
        threshold: { type: 'number', description: 'Minimum quality score 0-100. Default: none' },
        targetLicense: LIC,
      },
      required: ['name'],
    },
  },
  {
    name: 'depguard_should_use',
    description: 'Call before picking a package for a task (e.g. "date formatting"). Checks for a Node.js built-in first, then scores npm candidates: install, caution or write it yourself.',
    inputSchema: {
      type: 'object' as const,
      properties: {
        intent: { type: 'string', description: 'What you need, in a few words' },
        threshold: { type: 'number', description: 'Install threshold 0-100 (default 60)' },
        targetLicense: LIC,
      },
      required: ['intent'],
    },
  },
  {
    name: 'depguard_audit_project',
    description: 'Security audit of a whole project: direct, dev and transitive deps. Call before npm ci, or when asked about project security. Returns allow/warn/block, with vulnerabilities in the reasons; on warn or block, tell the user before installing.',
    inputSchema: {
      type: 'object' as const,
      properties: { path: PKGJSON, includeDevDependencies: { type: 'boolean', description: 'Default true with a lock file' }, targetLicense: LIC },
      required: ['path'],
    },
  },
  {
    name: 'depguard_audit_workspace',
    description: 'Call after cloning a repo, before it is opened in an IDE or direnv. Lists files that run on open (VS Code tasks, devcontainer, .envrc, JetBrains, Makefile, git hooks, filters), AI agent hooks and MCP servers, and text hidden in agent instructions.',
    inputSchema: {
      type: 'object' as const,
      properties: { path: { type: 'string', description: 'Absolute path to the repo' } },
      required: ['path'],
    },
  },
  {
    name: 'depguard_exposure',
    description: '"Was this machine hit?" Matches every lock file, global package and the npm cache against 117,000+ known-malicious npm packages, with locations and what to rotate. Exact versions only.',
    inputSchema: {
      type: 'object' as const,
      properties: {
        paths: { type: 'array', items: { type: 'string' }, description: 'Folders to search (default: home)' },
        includeGlobal: { type: 'boolean', description: 'Default true' },
        includeCache: { type: 'boolean', description: 'Default true' },
        maxDepth: { type: 'number', description: 'Default 8' },
      },
    },
  },
  {
    name: 'depguard_mcp_audit',
    description: '"Are my MCP servers safe?" Checks every MCP server configured for Claude, Cursor, VS Code, Windsurf, Gemini: malware, wrong or missing package, unpinned npx, keys in plain text, plain HTTP. Each finding has the exact fix.',
    inputSchema: {
      type: 'object' as const,
      properties: {
        projects: { type: 'array', items: { type: 'string' }, description: 'Project folders (default: current + known)' },
        offline: { type: 'boolean', description: 'Skip npm checks' },
      },
    },
  },
  // --- listed only with --all-tools (always callable) ---
  {
    name: 'depguard_reach',
    description: 'If a release of this package were hijacked, where would it run (install, tools, app, browser) and which kinds of secret could it read there? Without name: the whole project.',
    inputSchema: {
      type: 'object' as const,
      properties: { path: { type: 'string', description: 'Absolute project root' }, name: { type: 'string', description: 'Package, optionally @version' } },
      required: ['path'],
    },
  },
  {
    name: 'depguard_review',
    description: 'After code changes: finds leftovers such as console.log, empty catch, broken imports, bare TODOs, orphan files.',
    inputSchema: {
      type: 'object' as const,
      properties: {
        path: { type: 'string', description: 'Absolute project root' },
        mode: { type: 'string', description: 'quick (default) or full' },
      },
      required: ['path'],
    },
  },
  {
    name: 'depguard_audit',
    description: 'Details of one published package: vulnerabilities, source scan, install scripts, license. Before an install, use depguard_guard.',
    inputSchema: {
      type: 'object' as const,
      properties: { name: { type: 'string', description: 'Package name, or name@version' }, version: { type: 'string', description: 'Default latest' }, targetLicense: LIC },
      required: ['name'],
    },
  },
  {
    name: 'depguard_remediate',
    description: 'Which direct deps to bump to clear the vulnerabilities, highest impact first. Read-only.',
    inputSchema: {
      type: 'object' as const,
      properties: { path: PKGJSON, includeDevDependencies: DEV, targetLicense: LIC },
      required: ['path'],
    },
  },
  {
    name: 'depguard_audit_deep',
    description: 'Vulnerabilities across the full transitive tree of one package.',
    inputSchema: {
      type: 'object' as const,
      properties: { name: { type: 'string', description: 'Package name' }, maxDepth: { type: 'number', description: 'Default 5, max 10' }, targetLicense: LIC },
      required: ['name'],
    },
  },
  {
    name: 'depguard_sweep',
    description: 'Unused and undeclared (phantom) dependencies in a project.',
    inputSchema: {
      type: 'object' as const,
      properties: { path: { type: 'string', description: 'Absolute project root' }, includeDevDependencies: DEV },
      required: ['path'],
    },
  },
  {
    name: 'depguard_score',
    description: 'Quality score 0-100 for one package.',
    inputSchema: {
      type: 'object' as const,
      properties: { name: { type: 'string', description: 'Package name' }, targetLicense: LIC },
      required: ['name'],
    },
  },
  {
    name: 'depguard_verify',
    description: 'Does this package name exist on npm, and is it a typosquat?',
    inputSchema: {
      type: 'object' as const,
      properties: { name: { type: 'string', description: 'Package name' } },
      required: ['name'],
    },
  },
  {
    name: 'depguard_search',
    description: 'Search npm by keywords, ranked by depguard score.',
    inputSchema: {
      type: 'object' as const,
      properties: {
        keywords: { type: 'string', description: 'Keywords' },
        limit: { type: 'number', description: 'Default 10' },
        minScore: { type: 'number', description: 'Default 0' },
      },
      required: ['keywords'],
    },
  },
  {
    name: 'depguard_audit_bulk',
    description: 'Details of several published packages (names, name@version, or a dependencies object). Before an install, use depguard_guard.',
    inputSchema: {
      type: 'object' as const,
      properties: {
        packages: { description: 'Names, or {"name": "range"}', oneOf: [{ type: 'array', items: { type: 'string' } }, { type: 'object' }] },
        targetLicense: LIC,
      },
      required: ['packages'],
    },
  },
  {
    name: 'depguard_sbom',
    description: 'CycloneDX 1.6 SBOM of a project (EU CRA, US EO 14028); includeVex adds vulnerabilities.',
    inputSchema: {
      type: 'object' as const,
      properties: { path: PKGJSON, includeVex: { type: 'boolean', description: 'Default false (slower)' }, includeDevDependencies: DEV, targetLicense: LIC },
      required: ['path'],
    },
  },
]

/** Listed by default: the security checks an agent should reach for unprompted. */
export const CORE_TOOLS = new Set([
  'depguard_guard', 'depguard_should_use', 'depguard_audit_project',
  'depguard_audit_workspace', 'depguard_exposure', 'depguard_mcp_audit',
])

/** --all-tools or DEPGUARD_ALL_TOOLS=1 lists every tool. Unlisted tools stay callable. */
export const ALL_TOOLS_LISTED = process.argv.includes('--all-tools') || process.env.DEPGUARD_ALL_TOOLS === '1'

/**
 * The transitive advisories in an audit carry npm's full advisory records (numeric id, URL,
 * CWE list, empty CVSS). For the model only the GHSA id, title, severity and affected range
 * matter; the rest was most of the response. The library API keeps the full records.
 */
export function compactProjectAudit<T extends { transitiveSummary?: { details?: Array<{ advisories?: unknown[] }> } }>(result: T): T {
  const details = result.transitiveSummary?.details
  if (!details) return result
  const compact = (a: unknown) => {
    const x = a as { url?: string; title?: string; severity?: string; vulnerable_versions?: string; cvss?: { score?: number } }
    const ghsa = x.url?.match(/GHSA-[a-z0-9-]+/i)?.[0]
    return {
      ...(ghsa ? { id: ghsa } : {}),
      title: x.title,
      severity: x.severity,
      ...(x.vulnerable_versions ? { range: x.vulnerable_versions } : {}),
      ...(x.cvss?.score ? { cvss: x.cvss.score } : {}),
    }
  }
  return {
    ...result,
    transitiveSummary: { ...result.transitiveSummary, details: details.map(d => ({ ...d, advisories: d.advisories?.map(compact) })) },
  }
}

/** tools/list payload: every tool is read-only; the ones that call npm or GitHub are open-world. */
export const LISTED_TOOLS = TOOLS.filter(t => ALL_TOOLS_LISTED || CORE_TOOLS.has(t.name)).map(t => ({
  ...t,
  title: TOOL_TITLES[t.name],
  annotations: {
    readOnlyHint: true,
    destructiveHint: false,
    idempotentHint: true,
    openWorldHint: !LOCAL_TOOLS.has(t.name),
  },
}))

/**
 * Deprecated MCP tool names kept alive as aliases so existing agent wiring keeps
 * working after the 1.13 rename. Maps old name → canonical name. Removal target:
 * next major (2.0). Not exposed via tools/list — agents see only the canonical
 * names — but tools/call dispatches them and emits a one-line stderr notice.
 */
const TOOL_ALIASES: Record<string, string> = {
  depguard_workspace_audit: 'depguard_audit_workspace',
}
const warnedAliases = new Set<string>()
function resolveToolName(name: string): string {
  const canonical = TOOL_ALIASES[name]
  if (canonical && !warnedAliases.has(name)) {
    warnedAliases.add(name)
    process.stderr.write(`depguard: MCP tool '${name}' is deprecated and will be removed in a future major release. Use '${canonical}' instead.\n`)
  }
  return canonical ?? name
}

interface JsonRpcRequest {
  jsonrpc: '2.0'
  id: number | string
  method: string
  params?: Record<string, unknown>
}

interface JsonRpcResponse {
  jsonrpc: '2.0'
  id: number | string | null
  result?: unknown
  error?: { code: number; message: string; data?: unknown }
}

function success(id: number | string, result: unknown): JsonRpcResponse {
  return { jsonrpc: '2.0', id, result }
}

function error(id: number | string | null, code: number, message: string): JsonRpcResponse {
  return { jsonrpc: '2.0', id, error: { code, message } }
}

/** Maximum response size in characters to avoid exceeding MCP client limits */
/** Keep responses under 50K to avoid MCP client limits (~12K tokens) */
const MAX_RESPONSE_CHARS = 50_000

function toolResult(toolName: string, content: unknown, argCount?: number): unknown {
  const responseJson = JSON.stringify(content)
  const savings = calculateSavings(toolName, responseJson, argCount)

  // Record local stats (never sent anywhere)
  const contentObj = content as Record<string, unknown>
  const workspaceSummary = toolName === 'depguard_audit_workspace'
    ? (contentObj.summary as { high?: number } | undefined)
    : undefined
  recordCall(toolName, {
    tokensSaved: savings.saved,
    packagesAudited: toolName.includes('audit') && toolName !== 'depguard_audit_workspace' && toolName !== 'depguard_mcp_audit' ? (argCount ?? 1) : 0,
    threatsBlocked: toolName === 'depguard_guard' && contentObj.decision === 'block'
      ? 1
      : workspaceSummary?.high ?? 0,
    reviewFindings: toolName === 'depguard_review' ? (contentObj.totalFindings as number ?? 0) : 0,
  })

  // Two numbers only: the step-by-step estimate used to be longer than most answers.
  const enriched = { ...(content as Record<string, unknown>), tokenSavings: { saved: savings.saved, percentSaved: savings.percentSaved } }
  // Compact JSON: indentation cost ~20% more tokens for the agent and adds nothing for it.
  let resultJson = JSON.stringify(enriched)

  // If response is too large, condense it to fit MCP client limits
  if (resultJson.length > MAX_RESPONSE_CHARS) {
    const condensed = condenseResult(enriched, toolName)
    resultJson = JSON.stringify(condensed)
  }

  return {
    content: [{ type: 'text', text: resultJson }],
  }
}

/**
 * Condense a large result by removing verbose fields while keeping the summary.
 * This ensures bulk/project audits don't exceed MCP client limits.
 */
function condenseResult(data: Record<string, unknown>, toolName: string): Record<string, unknown> {
  // For bulk/project audits: keep summary, remove individual package details
  if (toolName === 'depguard_audit_bulk' || toolName === 'depguard_audit_project') {
    const results = data.results as Array<Record<string, unknown>> | undefined
    if (results && Array.isArray(results)) {
      const condensedResults = results.map(r => ({
        name: r.name,
        version: r.version,
        score: scoreFromReport(r as unknown as Parameters<typeof scoreFromReport>[0]),
        vulnerabilities: r.vulnerabilities ? {
          total: (r.vulnerabilities as Record<string, unknown>).total,
          critical: (r.vulnerabilities as Record<string, unknown>).critical,
          high: (r.vulnerabilities as Record<string, unknown>).high,
        } : undefined,
        deprecated: r.deprecated,
        hasInstallScripts: r.hasInstallScripts,
        license: r.license,
        warnings: (r.warnings as string[] | undefined)?.length ?? 0,
        codeAnalysisFindings: r.securityFindings ? (r.securityFindings as unknown[]).length : 0,
      }))
      return {
        ...data,
        ...(Array.isArray(data.unchecked) ? { unchecked: data.unchecked.slice(0, 50) } : {}),
        results: condensedResults,
        _condensed: true,
        _note: 'Response was condensed to fit MCP limits. Use depguard_audit on individual packages for full details.',
      }
    }
  }

  // For exposure: keep every finding, cap the locations listed per finding
  if (toolName === 'depguard_exposure') {
    const findings = data.findings as Array<Record<string, unknown>> | undefined
    return {
      ...data,
      findings: findings?.map(f => {
        const locations = f.locations as unknown[] | undefined
        return locations && locations.length > 10
          ? { ...f, locations: locations.slice(0, 10), totalLocations: locations.length }
          : f
      }),
      _condensed: true,
      _note: 'Response condensed: at most 10 locations listed per finding. Run `depguard-cli exposure --json` for every location.',
    }
  }

  // For sweep: keep summary, limit unused/maybeUnused lists
  if (toolName === 'depguard_sweep') {
    const unused = data.unused as unknown[] | undefined
    const maybeUnused = data.maybeUnused as unknown[] | undefined
    const phantomDeps = data.phantomDeps as unknown[] | undefined
    return {
      ...data,
      unused: unused?.slice(0, 20),
      maybeUnused: maybeUnused?.slice(0, 20),
      phantomDeps: phantomDeps?.slice(0, 20),
      _condensed: true,
      _note: `Response condensed. Showing first 20 of each category. Full counts: ${unused?.length ?? 0} unused, ${maybeUnused?.length ?? 0} maybe-unused, ${phantomDeps?.length ?? 0} phantom.`,
    }
  }

  // For SBOM: keep envelope + counts, drop the per-component list when too large
  if (toolName === 'depguard_sbom') {
    const components = data.components as unknown[] | undefined
    const vulns = data.vulnerabilities as unknown[] | undefined
    return {
      bomFormat: data.bomFormat,
      specVersion: data.specVersion,
      serialNumber: data.serialNumber,
      version: data.version,
      metadata: data.metadata,
      _condensed: true,
      _note: `SBOM condensed for MCP transport. Components: ${components?.length ?? 0}. Vulnerabilities: ${vulns?.length ?? 0}. Use the depguard-cli sbom command (or pass --output) to write the full document to disk.`,
      tokenSavings: data.tokenSavings,
    }
  }

  // For review: limit findings list
  if (toolName === 'depguard_review') {
    const findings = data.findings as unknown[] | undefined
    return {
      ...data,
      findings: findings?.slice(0, 30),
      _condensed: true,
      _note: `Response condensed. Showing first 30 of ${findings?.length ?? 0} findings.`,
    }
  }

  // Generic: just truncate the JSON
  return {
    _condensed: true,
    _note: 'Response was too large and has been condensed.',
    summary: data.summary ?? data.total ?? 'See depguard-cli for full output',
    tokenSavings: data.tokenSavings,
  }
}

/** Name the client gave in initialize, and whether this session already got the hook tip. */
let clientName: unknown = ''
let hookTipGiven = false

/** The hook tip, at most once per session, only in Claude Code, only while no hook is installed. */
function takeHookTip(): string | null {
  // The Claude Code plugin starts this server with DEPGUARD_PLUGIN=1 and brings the hook itself.
  if (hookTipGiven || process.env.DEPGUARD_PLUGIN === '1' || !isClaudeCodeClient(clientName)) return null
  hookTipGiven = true
  return isHookInstalled() ? null : hookTip(DEPGUARD_VERSION)
}

/** Reset per-session state (tests). */
export function resetSession(name: unknown = ''): void {
  clientName = name
  // Set by mcp-host.ts when this is not the first worker of the session
  hookTipGiven = process.env.DEPGUARD_MCP_TIP_GIVEN === '1'
}

async function handleRequest(req: JsonRpcRequest): Promise<JsonRpcResponse> {
  switch (req.method) {
    case 'initialize': {
      // Echo the client's version when we speak it, otherwise offer our newest (spec: version negotiation).
      const params = req.params as { protocolVersion?: unknown; clientInfo?: { name?: unknown } } | undefined
      resetSession(params?.clientInfo?.name)
      const requested = params?.protocolVersion
      const protocolVersion = typeof requested === 'string' && SUPPORTED_PROTOCOL_VERSIONS.includes(requested)
        ? requested
        : SUPPORTED_PROTOCOL_VERSIONS[0]
      return success(req.id, {
        protocolVersion,
        capabilities: { tools: {} },
        serverInfo: SERVER_INFO,
        instructions: SERVER_INSTRUCTIONS,
      })
    }

    case 'ping':
      return success(req.id, {})

    case 'notifications/initialized':
      // Client acknowledgment, no response needed but we return anyway
      return success(req.id, {})

    case 'tools/list':
      return success(req.id, { tools: LISTED_TOOLS })

    case 'tools/call': {
      const params = req.params as { name: string; arguments?: Record<string, unknown> } | undefined
      if (!params?.name) {
        return error(req.id, -32602, 'Missing tool name')
      }

      const args = params.arguments ?? {}
      const toolName = resolveToolName(params.name)
      void initAdvisoryUpdates()

      try {
        switch (toolName) {
          case 'depguard_audit': {
            if (!args.name) return error(req.id, -32602, 'name is required')
            const result = await audit(
              args.name as string,
              (args.targetLicense as string) ?? 'MIT',
              undefined,
              args.version as string | undefined,
            )
            return success(req.id, toolResult('depguard_audit', result))
          }

          case 'depguard_search': {
            if (!args.keywords) return error(req.id, -32602, 'keywords is required')
            const result = await search(args.keywords as string, {
              limit: (args.limit as number) ?? 10,
              minScore: (args.minScore as number) ?? 0,
            })
            return success(req.id, toolResult('depguard_search', result))
          }

          case 'depguard_score': {
            if (!args.name) return error(req.id, -32602, 'name is required')
            const result = await score(args.name as string, {
              targetLicense: (args.targetLicense as string) ?? 'MIT',
            })
            return success(req.id, toolResult('depguard_score', result))
          }

          case 'depguard_audit_bulk': {
            const raw = args.packages
            // Accept either an array of names or a dependencies object
            const packageNames: string[] = Array.isArray(raw)
              ? raw as string[]
              : typeof raw === 'object' && raw !== null
                ? Object.entries(raw as Record<string, unknown>).map(([name, range]) => typeof range === 'string' && /^\d+\.\d+\.\d+/.test(range) ? `${name}@${range}` : name)
                : []

            if (packageNames.length === 0) {
              return error(req.id, -32602, 'packages must be a non-empty array or dependencies object')
            }

            const result = await auditBulk(packageNames, {
              targetLicense: (args.targetLicense as string) ?? 'MIT',
            })
            return success(req.id, toolResult('depguard_audit_bulk', result, packageNames.length))
          }

          case 'depguard_audit_project': {
            const filePath = args.path as string
            if (!filePath) {
              return error(req.id, -32602, 'path is required')
            }
            try {
              const result = await auditProject(filePath, {
                includeDevDependencies: args.includeDevDependencies as boolean | undefined,
                targetLicense: args.targetLicense as string | undefined,
              })
              return success(req.id, toolResult('depguard_audit_bulk', compactProjectAudit(result), result.total))
            } catch (err) {
              const msg = err instanceof Error ? err.message : 'Failed to read package.json'
              return success(req.id, {
                content: [{ type: 'text', text: `Error: ${msg}` }],
                isError: true,
              })
            }
          }

          case 'depguard_remediate': {
            const filePath = args.path as string
            if (!filePath) {
              return error(req.id, -32602, 'path is required')
            }
            try {
              const result = await remediate(filePath, {
                includeDevDependencies: (args.includeDevDependencies as boolean) ?? false,
                targetLicense: args.targetLicense as string | undefined,
              })
              return success(req.id, toolResult('depguard_remediate', result, result.totalRemediations))
            } catch (err) {
              const msg = err instanceof Error ? err.message : 'Failed to read package.json'
              return success(req.id, {
                content: [{ type: 'text', text: `Error: ${msg}` }],
                isError: true,
              })
            }
          }

          case 'depguard_should_use': {
            if (!args.intent) return error(req.id, -32602, 'intent is required')
            const limit = (args.limit as number) ?? 5
            const result = await shouldUse(args.intent as string, {
              threshold: (args.threshold as number) ?? 60,
              targetLicense: (args.targetLicense as string) ?? 'MIT',
            })
            return success(req.id, toolResult('depguard_should_use', result, limit))
          }

          case 'depguard_guard': {
            const name = args.name as string
            if (!name) return error(req.id, -32602, 'name is required')
            const result = await guardInstall(name, {
              threshold: args.threshold as number | undefined,
              targetLicense: (args.targetLicense as string) ?? 'MIT',
            })
            const out = toolResult('depguard_guard', result) as { content: Array<{ type: string; text: string }> }
            const tip = takeHookTip()
            if (tip) out.content.push({ type: 'text', text: tip })
            return success(req.id, out)
          }

          case 'depguard_verify': {
            const name = args.name as string
            if (!name) return error(req.id, -32602, 'name is required')
            const result = await verify(name)
            return success(req.id, toolResult('depguard_verify', result))
          }

          case 'depguard_audit_deep': {
            const name = args.name as string
            if (!name) return error(req.id, -32602, 'name is required')
            const result = await auditTransitive(name, {
              maxDepth: (args.maxDepth as number) ?? 5,
              targetLicense: (args.targetLicense as string) ?? 'MIT',
            })
            return success(req.id, toolResult('depguard_audit_deep', result, result.totalTransitiveDeps))
          }

          case 'depguard_review': {
            const filePath = args.path as string
            if (!filePath) return error(req.id, -32602, 'path is required')
            const result = await review(filePath, {
              mode: (args.mode as 'quick' | 'full') ?? 'quick',
            })
            return success(req.id, toolResult('depguard_review', result))
          }

          case 'depguard_sweep': {
            const filePath = args.path as string
            if (!filePath) return error(req.id, -32602, 'path is required')
            const result = await sweep(filePath, {
              includeDevDependencies: (args.includeDevDependencies as boolean) ?? false,
            })
            return success(req.id, toolResult('depguard_sweep', result))
          }

          case 'depguard_sbom': {
            const filePath = args.path as string
            if (!filePath) return error(req.id, -32602, 'path is required')
            try {
              const result = await generateSBOM(filePath, {
                includeVex: (args.includeVex as boolean) ?? false,
                includeDevDependencies: (args.includeDevDependencies as boolean) ?? false,
                targetLicense: args.targetLicense as string | undefined,
              })
              return success(req.id, toolResult('depguard_sbom', result, result.components?.length ?? 0))
            } catch (err) {
              const msg = err instanceof Error ? err.message : 'Failed to generate SBOM'
              return success(req.id, {
                content: [{ type: 'text', text: `Error: ${msg}` }],
                isError: true,
              })
            }
          }

          case 'depguard_audit_workspace': {
            const repoPath = args.path as string
            if (!repoPath) return error(req.id, -32602, 'path is required')
            const result = auditWorkspace(repoPath)
            return success(req.id, toolResult('depguard_audit_workspace', result))
          }

          case 'depguard_exposure': {
            const paths = Array.isArray(args.paths) ? (args.paths as unknown[]).filter((p): p is string => typeof p === 'string') : []
            const result = scanExposure({
              roots: paths,
              includeGlobal: args.includeGlobal !== false,
              includeCache: args.includeCache !== false,
              // The answer goes to an AI model: kinds and counts, not variable names.
              secretNames: false,
              ...(typeof args.maxDepth === 'number' ? { maxDepth: args.maxDepth } : {}),
            })
            return success(req.id, toolResult('depguard_exposure', result))
          }

          case 'depguard_reach': {
            const projectPath = args.path as string
            if (!projectPath) return error(req.id, -32602, 'path is required')
            if (!statSync(projectPath, { throwIfNoEntry: false })?.isDirectory()) throw new Error(`No such folder: ${projectPath}`)
            const result = analyzeReach(projectPath, typeof args.name === 'string' && args.name ? { package: args.name } : {})
            return success(req.id, toolResult('depguard_reach', reachForModel(result)))
          }

          case 'depguard_mcp_audit': {
            const projects = Array.isArray(args.projects) ? (args.projects as unknown[]).filter((p): p is string => typeof p === 'string') : []
            const result = await auditMcpServers({ projects: projects.length ? projects : undefined, offline: args.offline === true })
            return success(req.id, toolResult('depguard_mcp_audit', result))
          }

          default:
            return error(req.id, -32601, `Unknown tool: ${params.name}`)
        }
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Unknown error'
        return success(req.id, {
          content: [{ type: 'text', text: `Error: ${message}` }],
          isError: true,
        })
      }
    }

    default:
      // Ignore unknown notifications (method starts with notifications/)
      if (req.method.startsWith('notifications/')) {
        return success(req.id, {})
      }
      return error(req.id, -32601, `Method not found: ${req.method}`)
  }
}

async function main() {
  // Show stats banner on startup (stderr only, never interferes with MCP protocol on stdout)
  setVersion(SERVER_INFO.version)
  if (process.env.DEPGUARD_MCP_RESUMED !== '1') printStatsBanner()

  // Clean up expired cache files on startup
  cleanupDiskCache()

  // Signed daily advisory update, checked in the background; tools/call re-checks every 6 hours.
  void initAdvisoryUpdates()

  const { createInterface } = await import('node:readline')

  const rl = createInterface({ input: process.stdin })

  // Requests run concurrently: a long scan (exposure, audit_deep) must not block ping or
  // other calls. Responses go out as each one finishes; the id ties them to the request.
  const cancelled = new Set<string | number>()
  const write = (response: JsonRpcResponse) => process.stdout.write(JSON.stringify(response) + '\n')

  for await (const line of rl) {
    const trimmed = line.trim()
    if (!trimmed) continue

    let req: JsonRpcRequest
    try {
      req = JSON.parse(trimmed) as JsonRpcRequest
    } catch {
      write(error(null, -32700, 'Parse error'))
      continue
    }

    // Notifications have no id and never get a response.
    if (req.id === undefined || req.id === null) {
      if (req.method === 'notifications/cancelled') {
        const id = (req.params as { requestId?: string | number } | undefined)?.requestId
        if (id !== undefined) cancelled.add(id)
      }
      continue
    }

    const id = req.id
    handleRequest(req)
      .then(response => { if (!cancelled.delete(id)) write(response) })
      .catch(() => { if (!cancelled.delete(id)) write(error(id, -32603, 'Internal error')) })
  }
}

main().catch(err => {
  process.stderr.write(`MCP server error: ${err.message}\n`)
  process.exit(1)
})
