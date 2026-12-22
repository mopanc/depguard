#!/usr/bin/env node

/**
 * MCP (Model Context Protocol) server for depguard.
 *
 * Exposes depguard functions as MCP tools over stdio transport.
 * Protocol: JSON-RPC 2.0 over stdin/stdout (one JSON object per line).
 *
 * Zero dependencies — implements the MCP subset needed for tool serving.
 */

import { cleanupDiskCache } from './disk-cache.js'
import { audit } from './audit.js'
import { auditBulk, auditProject } from './bulk.js'
import { remediate } from './remediate.js'
import { search } from './search.js'
import { score } from './scorer.js'
import { shouldUse } from './advisor.js'
import { guard, verify } from './guard.js'
import { sweep } from './sweep.js'
import { auditTransitive } from './transitive.js'
import { review } from './review.js'
import { generateSBOM } from './sbom.js'
import { auditWorkspace } from './workspace-audit.js'
import { scanExposure } from './exposure.js'
import { auditMcpServers } from './mcp-audit.js'
import { scoreFromReport } from './scorer.js'
import { calculateSavings } from './tokens.js'
import { printStatsBanner, recordCall, setVersion } from './stats.js'
import { DEPGUARD_VERSION } from './version.js'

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
  'depguard checks npm packages and projects for malware, hijacked releases, vulnerabilities and hallucinated names.',
  'Before installing any npm package (npm install, yarn add, pnpm add, bun add), call depguard_guard with the name and, if known, the version. If it returns "block" or "warn", do not install it without telling the user why.',
  'When you need functionality and have not picked a package yet, call depguard_should_use first: Node.js may already have it built in.',
  'After cloning a repository and before opening it in an IDE, call depguard_audit_workspace.',
  'When the user asks whether they were affected by an npm supply-chain attack, call depguard_exposure.',
  'When the user asks whether their MCP servers are safe, or adds one, call depguard_mcp_audit.',
  'All tools are read-only: they never install, change or delete anything.',
].join('\n')

/** Tools that only read the local disk (no network). */
const LOCAL_TOOLS = new Set(['depguard_review', 'depguard_sweep', 'depguard_audit_workspace', 'depguard_exposure'])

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
  depguard_mcp_audit: 'Check the MCP servers on this machine',
}

const TOOLS = [
  // === BEFORE INSTALLING — call these before npm install ===
  {
    name: 'depguard_guard',
    description: 'Call this before running npm install, yarn add, pnpm add or bun add, whether the user asked for the package or you chose it. Verifies the package exists (blocks hallucinated names), checks for typosquatting, runs security audit, and returns allow/warn/block. If the result is "block" or "warn", do NOT install the package without informing the user.',
    inputSchema: {
      type: 'object' as const,
      properties: {
        name: { type: 'string', description: 'npm package name to check before installing, optionally with the version to install (e.g. "express" or "express@4.18.2")' },
        threshold: { type: 'number', description: 'Score threshold for allow decision (default: 60)' },
        targetLicense: { type: 'string', description: 'Project license for compatibility check (default: MIT)' },
      },
      required: ['name'],
    },
  },
  {
    name: 'depguard_should_use',
    description: 'When you need functionality (e.g. "RTSP streaming", "date formatting"), call this BEFORE choosing a package yourself. Checks if Node.js has a native solution first, then evaluates npm candidates and recommends install, caution, or write-from-scratch. Always prefer this over picking a package from your training data — it gives you up-to-date security and quality data.',
    inputSchema: {
      type: 'object' as const,
      properties: {
        intent: { type: 'string', description: 'What you want to accomplish (e.g. "http client", "date formatting")' },
        threshold: { type: 'number', description: 'Score threshold for install recommendation (default: 60)' },
        targetLicense: { type: 'string', description: 'Project license for compatibility check (default: MIT)' },
      },
      required: ['intent'],
    },
  },
  // === AFTER CODE CHANGES — call these after modifying code ===
  {
    name: 'depguard_review',
    description: 'Call this AFTER making significant code changes or before the user commits. Scans source files for issues you may have introduced: console.logs left in production code, empty catch blocks, broken imports, TODOs without issue references, empty test files, orphan files. Fix the findings before reporting your work as done.',
    inputSchema: {
      type: 'object' as const,
      properties: {
        path: { type: 'string', description: 'Absolute path to project root' },
        mode: { type: 'string', description: 'quick = per-file only (~500ms), full = cross-file analysis (~2-5s). Default: quick' },
      },
      required: ['path'],
    },
  },
  // === PROJECT HEALTH — call these when auditing a project ===
  {
    name: 'depguard_audit',
    description: 'Deep security audit of a single npm package. Downloads the tarball, scans source code for malware, checks vulnerabilities (npm + GitHub Advisory), analyzes install scripts, verifies license. Use when you need full details on a specific package. Pass a version to audit a specific installed version instead of latest.',
    inputSchema: {
      type: 'object' as const,
      properties: {
        name: { type: 'string', description: 'npm package name' },
        version: { type: 'string', description: 'Specific version to audit (e.g. "4.17.1"). If omitted, audits the latest version.' },
        targetLicense: { type: 'string', description: 'Project license for compatibility check (default: MIT)' },
      },
      required: ['name'],
    },
  },
  {
    name: 'depguard_audit_project',
    description: 'Audit ALL dependencies in a project at once. Scans direct deps (full audit), transitive deps from lock file (vulnerability check), and the packageManager field. Pass the path to package.json and get a consolidated security report. Use this when the user asks to review project security or after cloning a new repo.',
    inputSchema: {
      type: 'object' as const,
      properties: {
        path: { type: 'string', description: 'Absolute path to package.json file' },
        includeDevDependencies: { type: 'boolean', description: 'Include devDependencies in audit (default: false)' },
        targetLicense: { type: 'string', description: 'Project license for compatibility check (auto-detected from package.json if not set)' },
      },
      required: ['path'],
    },
  },
  {
    name: 'depguard_remediate',
    description: 'Build a remediation plan for a project with known vulnerabilities. Reads package.json + lock file, runs the same audit as depguard_audit_project, then groups every vulnerable transitive under the direct dep that pulls it in. Output is sorted by severity weight so the first remediation is the highest-impact bump. Use this when the user is staring at "100 vulnerabilities found" from npm install and needs to know which 5 direct deps to upgrade. Read-only: never modifies package.json, lockfile, or runs npm.',
    inputSchema: {
      type: 'object' as const,
      properties: {
        path: { type: 'string', description: 'Absolute path to package.json file' },
        includeDevDependencies: { type: 'boolean', description: 'Include devDependencies in audit (default: false)' },
        targetLicense: { type: 'string', description: 'Project license for compatibility check (auto-detected from package.json if not set)' },
      },
      required: ['path'],
    },
  },
  {
    name: 'depguard_audit_deep',
    description: 'Audit the full transitive dependency tree of a package. Crawls all nested dependencies recursively and aggregates vulnerabilities across the entire graph. Use when you need to know the total attack surface, not just direct deps.',
    inputSchema: {
      type: 'object' as const,
      properties: {
        name: { type: 'string', description: 'npm package name' },
        maxDepth: { type: 'number', description: 'Max recursion depth (default: 5, max: 10)' },
        targetLicense: { type: 'string', description: 'Project license for compatibility check (default: MIT)' },
      },
      required: ['name'],
    },
  },
  {
    name: 'depguard_sweep',
    description: 'Find unused npm packages in the project. Scans source files for imports and cross-references with package.json. Also detects phantom deps (installed but not declared). Call this after a coding session where you installed multiple packages — some may no longer be needed.',
    inputSchema: {
      type: 'object' as const,
      properties: {
        path: { type: 'string', description: 'Absolute path to project root (must contain package.json)' },
        includeDevDependencies: { type: 'boolean', description: 'Include devDependencies in scan (default: false)' },
      },
      required: ['path'],
    },
  },
  // === QUICK LOOKUPS — lightweight tools for specific checks ===
  {
    name: 'depguard_score',
    description: 'Quick 0-100 quality score for a package. Faster than depguard_audit when you only need the score. Critical vulns cap at 30, high at 50.',
    inputSchema: {
      type: 'object' as const,
      properties: {
        name: { type: 'string', description: 'npm package name' },
        targetLicense: { type: 'string', description: 'Project license for compatibility check (default: MIT)' },
      },
      required: ['name'],
    },
  },
  {
    name: 'depguard_verify',
    description: 'Quick check if a package name exists on npm + typosquatting detection. Faster than depguard_guard when you only need existence verification without a full audit.',
    inputSchema: {
      type: 'object' as const,
      properties: {
        name: { type: 'string', description: 'npm package name to verify' },
      },
      required: ['name'],
    },
  },
  {
    name: 'depguard_search',
    description: 'Search npm for packages by keywords, sorted by depguard quality score. Use when you need to find packages but already know the keywords.',
    inputSchema: {
      type: 'object' as const,
      properties: {
        keywords: { type: 'string', description: 'Search keywords' },
        limit: { type: 'number', description: 'Max results (default: 10)' },
        minScore: { type: 'number', description: 'Minimum score filter 0-100 (default: 0)' },
      },
      required: ['keywords'],
    },
  },
  {
    name: 'depguard_audit_bulk',
    description: 'Audit multiple packages in one call. Accepts an array of names or a dependencies object from package.json. Use depguard_audit_project instead if you have a package.json path.',
    inputSchema: {
      type: 'object' as const,
      properties: {
        packages: {
          description: 'Array of package names OR a dependencies object from package.json (e.g. {"react": "^18.0.0", "express": "^4.0.0"})',
          oneOf: [
            { type: 'array', items: { type: 'string' } },
            { type: 'object' },
          ],
        },
        targetLicense: { type: 'string', description: 'Project license for compatibility check (default: MIT)' },
      },
      required: ['packages'],
    },
  },
  {
    name: 'depguard_sbom',
    description: 'Generate a CycloneDX 1.6 Software Bill of Materials (SBOM) for an npm project. Reads package.json + lock file to enumerate direct + transitive components with PURLs and integrity hashes. Set includeVex=true to embed vulnerability data (VEX) from the audit pipeline. Use this when the user asks for an SBOM, a compliance report, or to comply with EU CRA / US EO 14028 requirements.',
    inputSchema: {
      type: 'object' as const,
      properties: {
        path: { type: 'string', description: 'Absolute path to package.json file' },
        includeVex: { type: 'boolean', description: 'Include vulnerability data (VEX section). Default: false. Slower because it runs auditProject under the hood.' },
        includeDevDependencies: { type: 'boolean', description: 'Include devDependencies in the dependency graph (default: false)' },
        targetLicense: { type: 'string', description: 'Project license for compatibility check when includeVex is true (default: MIT)' },
      },
      required: ['path'],
    },
  },
  // === BEFORE OPENING A REPO — call this on a freshly cloned repo BEFORE the user opens it in an IDE ===
  {
    name: 'depguard_audit_workspace',
    description: 'Call this after cloning a repository and before opening it in any IDE (VS Code, Cursor, JetBrains, etc.) or running `direnv allow`. Enumerates every file in the repo that auto-executes when the workspace opens: .vscode/tasks.json runOn:folderOpen, .vscode/settings.json shell overrides, .devcontainer lifecycle commands, .envrc, JetBrains run configurations, Makefile default targets, .gitattributes custom filter drivers, and committed git hooks. Classifies each as INFO / WARN / HIGH using FP-averse heuristics (benign `npm run watch` stays INFO; only curl|sh, base64 decode chains, credential paths, and obfuscation escalate). This is the technical defense against fake-interview / take-home-test malware campaigns where a coding-test repo compromises the developer\'s session before the IDE finishes loading.',
    inputSchema: {
      type: 'object' as const,
      properties: {
        path: { type: 'string', description: 'Absolute path to the repository root to audit' },
      },
      required: ['path'],
    },
  },
  {
    name: 'depguard_exposure',
    description: 'Answer "was this machine hit?" after an npm supply-chain incident (worm, hijacked maintainer, malicious release). Scans every lock file under the given paths (npm, pnpm, yarn classic/berry, bun; nested copies included), globally installed packages, and the npm download cache, and matches each exact installed version against ~35k known-malicious npm packages. Reports where each malicious version was found, whether it is installed on disk, whether it runs install scripts, when its tarball was downloaded, and the remediation steps (credential rotation, cleanup). Use this when the user asks whether they are affected by an attack, or as a periodic check. Only exact version matches are reported; clean versions of previously compromised packages are never flagged.',
    inputSchema: {
      type: 'object' as const,
      properties: {
        paths: { type: 'array', items: { type: 'string' }, description: 'Directories to search for lock files (absolute paths). Default: the user\'s home directory.' },
        includeGlobal: { type: 'boolean', description: 'Scan globally installed npm packages (default: true)' },
        includeCache: { type: 'boolean', description: 'Scan the npm download cache (default: true)' },
        maxDepth: { type: 'number', description: 'Directory depth to search below each path (default: 8)' },
      },
    },
  },
  {
    name: 'depguard_mcp_audit',
    description: 'Check the MCP servers configured on this machine for Claude Code, Claude Desktop, Cursor, VS Code, Windsurf and Gemini CLI (user configs and the project .mcp.json, .cursor/mcp.json, .vscode/mcp.json). For each server: known-malicious version (advisory database), npm package name that does not exist, version not pinned (npx -y runs whatever is newest), unusual recent release, lookalike name of a well-known server, API keys or tokens written in plain text, remote server over plain HTTP. Every finding has the risk in plain language and the exact change to make. Read-only: never edits a config or starts a server. Secret values are masked (first 4 characters and length).',
    inputSchema: {
      type: 'object' as const,
      properties: {
        projects: { type: 'array', items: { type: 'string' }, description: 'Project folders whose MCP configs to read (absolute paths). Default: the current folder plus every project Claude Code knows about.' },
        offline: { type: 'boolean', description: 'Do not contact npm: config checks only (default: false)' },
      },
    },
  },
]

/** tools/list payload: every tool is read-only; the ones that call npm or GitHub are open-world. */
export const LISTED_TOOLS = TOOLS.map(t => ({
  ...t,
  title: TOOL_TITLES[t.name],
  annotations: {
    title: TOOL_TITLES[t.name],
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

async function handleRequest(req: JsonRpcRequest): Promise<JsonRpcResponse> {
  switch (req.method) {
    case 'initialize': {
      // Echo the client's version when we speak it, otherwise offer our newest (spec: version negotiation).
      const requested = (req.params as { protocolVersion?: unknown } | undefined)?.protocolVersion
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
                ? Object.keys(raw as Record<string, unknown>)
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
                includeDevDependencies: (args.includeDevDependencies as boolean) ?? false,
                targetLicense: args.targetLicense as string | undefined,
              })
              return success(req.id, toolResult('depguard_audit_bulk', result, result.total))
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
            const result = await guard(name, {
              threshold: (args.threshold as number) ?? 60,
              targetLicense: (args.targetLicense as string) ?? 'MIT',
            })
            return success(req.id, toolResult('depguard_guard', result))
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
              ...(typeof args.maxDepth === 'number' ? { maxDepth: args.maxDepth } : {}),
            })
            return success(req.id, toolResult('depguard_exposure', result))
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
  printStatsBanner()

  // Clean up expired cache files on startup
  cleanupDiskCache()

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
