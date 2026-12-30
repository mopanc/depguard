# depguard — Agent Skill Instructions

> Add this to your CLAUDE.md, .cursorrules, or agent instruction file to teach your AI coding agent how to use depguard.

---

## What is depguard?

depguard is an MCP server for npm security. It answers whether a machine was hit by known npm malware (117,000+ known-malicious packages, updated daily), checks the MCP servers your AI tools start, and checks packages before they are installed: vulnerabilities, supply-chain signals, license compliance, maintenance health and quality. It also generates CycloneDX 1.6 SBOMs.

It has 17 tools. Six are listed by default to keep the context small: `depguard_guard`, `depguard_should_use`, `depguard_audit_project`, `depguard_audit_workspace`, `depguard_exposure` and `depguard_mcp_audit`. The other eleven are callable by name, or listed when the server starts with `--mcp --all-tools`.

## When to use depguard

**Always call depguard before:**
- Running `npm install <package>`
- Adding a dependency to package.json
- Recommending a package to the user
- Evaluating multiple package options

**Also use depguard when:**
- The user asks "should I use X?" or "what's a good library for Y?"
- Reviewing an existing project's dependencies
- The user asks about security or vulnerabilities in their project

## Available MCP Tools

### `depguard_guard`: before any install.

Call this before `npm`, `yarn`, `pnpm` or `bun` installs or adds a package, whether the user asked for it or you chose it. It checks that the package exists, lookalike names, known malware, vulnerabilities and unusual recent releases.

**Input:** `{ "name": "lodash@4.17.21" }`
**Returns:** `allow`, `warn` or `block`. On `warn` or `block`, tell the user before installing.

### `depguard_exposure`: was this machine hit?

Call this when the user asks whether they were affected by an npm attack. It matches every lock file, global install and the npm cache against the known-malicious database, by exact version, and says where each match is and what to rotate.

**Input:** `{}` (all fields optional; `paths` defaults to the home folder)

### `depguard_mcp_audit`: are the MCP servers safe?

Call this when the user adds an MCP server or asks whether their AI tools are safe. It reads the MCP configs of Claude Code, Claude Desktop, Cursor, VS Code, Windsurf and Gemini CLI and reports malware, the wrong package, unpinned versions, plain-text keys and plain HTTP, each with the exact fix.

### `depguard_reach`: what could a hijacked package reach?

Call this when the user asks what a compromised dependency could touch in a project. It says where the package would run (install, tools, app, browser), the import path that leads there, and the kinds of secret in reach. It is a hypothesis: never present it as a problem with the package, and never read "no import path found" as safe.

**Input:** `{ "path": "/abs/project", "name": "chalk" }` (without `name`, the whole project)

### 1. `depguard_should_use` — Primary tool. Start here.

Call this when the user describes what they need (not a specific package).

**Input:** `{ "intent": "yaml parser" }`
**Returns:** Recommendation with one of four actions:
- `use-native` — Node.js has a built-in API. No package needed.
- `install` — Package scores well. Safe to install.
- `caution` — Package has risks. Review with user before installing.
- `write-from-scratch` — Better to implement the functionality yourself.

**Use when:** "I need an HTTP client", "I need to parse YAML", "I need UUID generation"

### 2. `depguard_audit` — Deep analysis of a specific package.

Call this when the user wants the details of a published package. To decide on an install, call `depguard_guard` instead: it answers `allow`, `warn` or `block`.

**Input:** `{ "name": "express", "targetLicense": "MIT" }` or with a specific version: `{ "name": "express", "version": "4.17.1" }`
**Returns:** Full report with vulnerabilities, score, license compatibility, install script analysis, fix suggestions.

**Use when:** "Install express", "Is lodash safe?", "Audit this package", "Check express@4.17.1"

### 3. `depguard_score` — Quick quality check.

Call this when you need a fast score without full audit details.

**Input:** `{ "name": "axios", "targetLicense": "MIT" }`
**Returns:** Score 0-100 with breakdown (security, maintenance, popularity, license, dependencies).

**Use when:** Comparing multiple packages quickly, filtering search results.

### 4. `depguard_search` — Find packages by keywords.

Call this when looking for packages matching a description.

**Input:** `{ "keywords": "markdown parser", "limit": 5, "minScore": 60 }`
**Returns:** Ranked list of packages sorted by depguard quality score.

**Use when:** "Find me a good markdown library", "What options are there for X?"

### 5. `depguard_audit_project` — Audit entire package.json.

Call this before `npm ci` or another install from a lock file, and to review all dependencies in a project at once. Handle `decision` as you handle the one of `depguard_guard`. Scans direct deps (full audit), transitive deps from lock file (vulnerability check), and the `packageManager` field if present.

**Input:** `{ "path": "./package.json" }`. Dev dependencies are included when there is a lock file; `"includeDevDependencies": false` leaves out their full check.
**Returns:** `decision` (allow, warn or block) with `reasons`, and a report with direct dep audits, transitive vulnerability summary (from lock file), packageManager audit, and overall severity counts.

**Use when:** "Audit my project", "Are my dependencies safe?", "Security review"

### 6. `depguard_audit_bulk` — Audit multiple specific packages.

Call this to compare packages. Before an install, call `depguard_guard` once for each package instead. Names npm does not have come back in `notFound`, and are not clean.

**Input:** `{ "packages": ["react", "express", "lodash"], "targetLicense": "MIT" }`
**Returns:** Same as audit_project but for a specific list.

**Use when:** Comparing a shortlist of candidates, auditing a subset of dependencies.

### 7. `depguard_audit_workspace` — Pre-open repo audit (auto-exec surface).

Call this BEFORE opening a freshly cloned repository in any IDE, and before running `direnv allow`. Enumerates every file in the repo that auto-executes when the workspace opens (`.vscode/tasks.json` `runOn:folderOpen`, `.vscode/settings.json` shell overrides, `.devcontainer` lifecycle commands, `.envrc`, JetBrains run configurations, Makefile default targets, `.gitattributes` filter drivers, committed git hooks) and classifies each as INFO / WARN / HIGH with FP-averse heuristics.

**Input:** `{ "path": "/absolute/path/to/cloned/repo" }`
**Returns:** `{ scannedPath, surfacesChecked, findings: [{ source, file, trigger, command, severity, reasons }], summary: { high, warn, info }, note }`

**Use when:** "I just cloned this repo", "is it safe to open this in VS Code?", "audit before I open the workspace", review of any take-home-test / coding-challenge repository, or any repo received from an untrusted source. This is the technical defense against the fake-interview / DEV#POPPER family of attacks.

### 8. `depguard_sbom` — Generate a CycloneDX 1.6 SBOM.

Call this when the user asks for an SBOM, a Software Bill of Materials, a CycloneDX file, or mentions a compliance requirement (EU CRA, US EO 14028, OMB M-22-18, SOC 2, FedRAMP, supplier security questionnaire).

**Input:** `{ "path": "./package.json", "includeVex": true, "includeDevDependencies": false }`
**Returns:** A CycloneDX 1.6 BOM document with components (PURLs + integrity hashes), the dependency graph, and (when `includeVex` is true) inline vulnerability data with CVE/GHSA IDs, CVSS ratings, and patched-version recommendations.

**Use when:** "Generate an SBOM", "I need a CycloneDX file for X", "We need to ship an SBOM with our release", "The customer is asking for a Bill of Materials".

## Quick Decision Flow

| Situation | Tool to use |
|-----------|-------------|
| "Was I hit by this npm attack?" | `depguard_exposure` |
| "Are my MCP servers safe?" | `depguard_mcp_audit` |
| "If this package were hijacked, what could it reach?" | `depguard_reach` |
| "I need X functionality" | `depguard_should_use` |
| "Install package Y" | `depguard_guard` |
| "I just cloned a repo, safe to open?" | `depguard_audit_workspace` |
| "Audit my project" | `depguard_audit_project` |
| "Compare A vs B vs C" | `depguard_audit_bulk` |
| "Deep dive on package Y" | `depguard_audit` |
| "Find a library for X" | `depguard_search` |
| "Clean up unused deps" | `depguard_sweep` |
| "Review my code" | `depguard_review` |
| "Generate an SBOM" / "I need CycloneDX" | `depguard_sbom` |

## Detailed Decision Flow

```
User needs functionality
        │
        ▼
  depguard_should_use(intent)
        │
        ├─ "use-native" → Show native API + example code. Do NOT install.
        ├─ "install" → Call depguard_guard, then install.
        ├─ "caution" → Warn user. Show risks. Ask before installing.
        └─ "write-from-scratch" → Suggest implementing it. Explain why.

User names a specific package
        │
        ▼
  depguard_guard(package)
        │
        ├─ "allow" → Nothing known against it. Install.
        ├─ "warn"  → Tell the user the reasons. Wait for a yes.
        └─ "block" → Do NOT install. Explain why.
```

## Score Interpretation

| Score | Action | What to tell the user |
|-------|--------|----------------------|
| >= 60 | **Install** | "This package scores well. Run depguard_guard before installing." |
| 40-59 | **Caution** | "This package has some concerns. Here are the risks: [list]. Want to proceed?" |
| < 40 | **Write your own** | "This package scores too low. I recommend implementing this yourself because [reasons]." |
| N/A | **Use native** | "Node.js has a built-in API for this: [api]. No package needed." |

## When to Block an Install

**Stop and alert the user if:**
- Package has **critical vulnerabilities** with no fix available
- Install script analysis returns `suspicious: true` with critical-severity risks
- `guard` says something could not be checked: that is not a clean result
- License is incompatible with the project

**Example response when blocking:**
> "I checked this package with depguard and found critical security issues:
> - 1 critical vulnerability (Prototype Pollution) — no fix available
> - Suspicious install script detected: credential file access (~/.npmrc)
> - Score: 23/100
>
> I recommend not installing this package. Would you like me to find a safer alternative?"

## Token Savings

Every depguard response includes a short `tokenSavings` field. Mention it when relevant:
- `saved`: tokens saved compared with equivalent manual research
- `percentSaved`: percentage saved

Both are estimates, not measurements.

## Best Practices

1. **Always check `depguard_should_use` first** for new intents — it may recommend a native Node.js API
2. **Call `depguard_guard` before every install**, once for each package
3. **The score is about quality, not safety**: mention a low one, but let `guard` decide on security
4. **Mention native alternatives** when they exist — they reduce attack surface
5. **Use `depguard_audit_project`** when starting work on an existing project
6. **Report suspicious scripts immediately** — these are potential supply chain attacks

## Setup

In Claude Code (2.1.275 or later), the plugin installs the install hook and the MCP tools in one step:

```
/plugin install depguard --marketplace mopanc/depguard#plugin
```

Or set them up separately (use the plugin or these commands, not both):

```bash
# Claude Code: check every install before it runs, no context cost
npx depguard-cli@latest hook install

# Codex (then trust the hook when Codex opens, or in /hooks) and Gemini CLI: the same check
npx depguard-cli@latest hook install --agent codex
npx depguard-cli@latest hook install --agent gemini

# Claude Code: the MCP tools
claude mcp add --scope user depguard -- npx -y depguard-cli@1.28.0 --mcp

# Any MCP client (Claude Desktop, Cursor, Windsurf, Continue.dev, Cline, Roo Code)
# Add to your MCP config:
{
  "mcpServers": {
    "depguard": {
      "command": "npx",
      "args": ["-y", "depguard-cli@1.28.0", "--mcp"]
    }
  }
}
```

No API keys needed. No accounts. No configuration beyond the MCP setup.
