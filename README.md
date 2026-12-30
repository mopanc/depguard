# depguard

**Is this machine safe from npm malware, and is your AI agent?** One command checks every project, global install and the npm cache against 117,000+ known-malicious npm packages, checks the MCP servers your AI tools start, and offers to guard every future install.

[![npm](https://img.shields.io/npm/v/depguard-cli)](https://www.npmjs.com/package/depguard-cli) [![license](https://img.shields.io/npm/l/depguard-cli)](LICENSE)

```bash
npx depguard-cli@latest
```

Example output:

```
  Malware      CLEAN  15,628 package versions checked, none known to be malicious
  MCP servers  CLEAN  3 checked, nothing to fix

  Protect your AI agent (nothing changes without a yes):
  Check every package Claude Code installs, before it installs it? (no context cost) [Y/n]
```

Free, open source, zero dependencies. Your code is never uploaded. Checking a package sends its name and version to npm and GitHub, as `npm audit` does: [every request depguard makes](https://depguard.dev/docs#privacy).

## What it checks

- **Your machine.** Every lock file under your home folder (npm, pnpm, Yarn, Bun), global installs and the download caches of npm, Yarn, pnpm and Bun, matched by exact version. When something is found, it says where, whether it was installed, and what to rotate.
- **Your AI tools.** The MCP servers configured for Claude Code, Claude Desktop, Cursor, VS Code, Windsurf and Gemini CLI: malware, the wrong package, unpinned versions, keys in plain text. Each finding comes with the exact fix.
- **A repository you were sent.** What it would make your editor or AI agent run by itself, and text in the agent instructions that people cannot see.
- **Every install, from now on.** In Claude Code, Codex and Gemini CLI, a hook checks each install before it runs, with the packages it would bring and the scripts it is called from. It blocks only versions confirmed as malicious, asks about risky ones, and stays silent when there is nothing to say.

## Commands you might need

| When | Run |
|---|---|
| A new npm attack is in the news | `npx depguard-cli@latest exposure` |
| You added an MCP server | `npx depguard-cli@latest mcp` |
| Before installing a package | `npx depguard-cli@latest guard <package>` |
| Before opening a repo someone sent you | `npx depguard-cli@latest audit-workspace <folder>` |
| Is this project set up to resist an attack? | `npx depguard-cli@latest check` |
| If a package were hijacked, what could it reach here? | `npx depguard-cli@latest reach <package>` |
| Every push, in GitHub Actions | `uses: mopanc/depguard-action@v1` ([Marketplace](https://github.com/marketplace/actions/depguard-npm-malware-and-install-safety)) |

What depguard does not catch is written down too: [limits](https://depguard.dev/limits).

`depguard-cli help all` lists everything else: package audits, SBOM, unused dependencies and more.

## In your AI agent

**Claude Code plugin:** the install hook and the MCP tools in one step, both pinned to the same depguard version and updated with the plugin. In Claude Code (2.1.275 or later):

```
/plugin install depguard --marketplace mopanc/depguard#plugin
```

From a terminal: `claude plugin install depguard --marketplace 'mopanc/depguard#plugin'`. The `plugin` branch holds only the plugin, so this downloads about 160 KB instead of the whole repository. Use the plugin or the two commands below, not both, or every install is checked twice.

`npx depguard-cli@latest` offers the hook and the MCP tools for Claude Code. To set them up yourself:

```bash
npx depguard-cli@latest hook install                                   # check every install, no context cost
claude mcp add --scope user depguard -- npx -y depguard-cli@1.28.0 --mcp      # security tools for the agent
```

**Codex and Gemini CLI** have the same hook:

```bash
npx depguard-cli@latest hook install --agent codex     # then open Codex and trust the hook, or type /hooks
npx depguard-cli@latest hook install --agent gemini    # then restart Gemini CLI
```

Codex skips the hook until you trust it, and asks again after every depguard update. In both, a risky package stops the command and the agent is told to ask you.

<details>
<summary>Cursor, Claude Desktop, Windsurf, VS Code and other MCP clients</summary>

```json
{
  "mcpServers": {
    "depguard": { "command": "npx", "args": ["-y", "depguard-cli@1.28.0", "--mcp"] }
  }
}
```

</details>

The server uses about 50 MiB while nobody asks it anything (Linux, Node 26). `npx` keeps a process of its own open next to the server, about 90 MiB in our test. On a small machine with several agents, run `npm install -g depguard-cli@1.28.0` and set the MCP command to `depguard-cli` with the argument `--mcp`. You then update it yourself.

## Can I trust the results?

- **Current without upgrading.** The database ships in the package and a signed daily update (a few KB, Ed25519-verified) keeps a pinned version current. If it cannot be fetched or verified, the bundled copy is used. `DEPGUARD_OFFLINE=1` turns it off.
- **No false alarms by design.** Only exact versions listed in an advisory are called malicious. Clean versions of a package that was once compromised are never flagged, and every database update is tested against known-clean versions.
- **Local.** The malware database ships with the package. No account, no telemetry.
- **Read-only.** depguard never changes your projects. The only changes it makes are the ones you say yes to, and each one says how to undo it.

## Reference

Every command, MCP tool, scoring rule and data source: **[docs/REFERENCE.md](docs/REFERENCE.md)** and [depguard.dev/docs](https://depguard.dev/docs). Changes: [CHANGELOG.md](CHANGELOG.md).

## About

**Design principles.** Zero runtime dependencies. Never throws on network errors: returns degraded results with warnings. TypeScript strict. 100% offline tests. False-positive aversion is a hard constraint for every detection rule, depguard is a security tool, and a security tool with poor precision destroys its own trust.

**Development.**

```bash
npm test          # offline tests
npm run check     # version + build + lint + test + audit:security (gates publish)
```

**Author.** Jorge Morais ([jorgemopanc.com](https://jorgemopanc.com) · [LinkedIn](https://www.linkedin.com/in/jorge-mopanc/)), Tech Lead at Balanças Marques in Braga, Portugal, building edge-to-cloud systems for industrial operations. Issues, PRs, and bug reports welcome. If depguard saves you from a malicious install or unblocks a compliance audit and you'd like to support the project, [GitHub Sponsors](https://github.com/sponsors/mopanc) is the cleanest way, no expectations, the tool is free and will stay so.

**License.** Apache-2.0, see [LICENSE](LICENSE).
