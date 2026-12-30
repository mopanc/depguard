# Roadmap

Where depguard is going in 2027, and the rules it follows to get there.

depguard answers two questions for developers and their AI agents: **"is this package safe to install?"** and **"was this machine hit?"**. The next step is to answer them earlier than anyone else, and to cover the new attack surface that AI agents bring with them (MCP servers, agent configs), without ever accusing an innocent package.

**Focus for 2027: supply-chain attacks in the age of AI agents, done well.** Agents install packages faster than anyone can review them, and most npm hijacks are live for only a few hours. So the next versions do three things: hold back releases that are too new to trust (1.22), show where a compromised dependency would run in your project and what it could reach there (1.23), and prove in public what depguard catches and what it misses (1.24). Everything else waits until these are done properly.

What already shipped is in [CHANGELOG.md](CHANGELOG.md).

---

## Ground rules

These apply to every item below. An item that cannot meet them does not ship.

1. **Precision over recall.** A missed attack is recoverable; a false accusation is not. A package or version is called *malicious* only when an official advisory (GitHub Advisory Database, OSV, npm security) confirms it, and only for the affected versions.
2. **Facts, not verdicts.** Early signals are reported as what they are ("published without the provenance the previous 40 releases had"), never as "malicious".
3. **Nothing leaves the user's machine.** The CLI and the MCP server send no telemetry. Public statistics come only from depguard's own infrastructure (the daily watch and the website).
4. **Zero runtime dependencies.** A security tool must not become a supply-chain risk itself.
5. **Every detector ships with a precision test.** Clean versions around known incidents, and the most popular packages at their current version, must stay unflagged (`tests/advisory-precision.test.ts` is the model).
6. **Read-only.** depguard tells you what to change. It never installs, edits or deletes on its own.
7. **What protects a person is free, always.** Checking your own machine, your projects and your installs will never be behind a paid plan.

---

## Status at a glance

| Version | Theme | Status |
|---|---|---|
| 1.16 | A sturdier MCP server | Shipped 2026-12-22 |
| 1.17 | Early warning: hijack signals, private watch, sealed log | Shipped 2026-12-22 |
| 1.18 | MCP server audit (`depguard mcp`) | Shipped 2026-12-22, two checks open |
| 1.19 | One command, Claude Code install hook, smaller MCP footprint | Shipped 2026-12-24 |
| 1.20 | Signed daily updates of the advisory database | Shipped 2026-12-24 |
| 1.21 | Claude Code plugin | Shipped 2026-12-24 |
| 1.22 | Release cooldown and the GitHub Action | Shipped 2026-12-25 |
| 1.23 | Blast radius: where a hijacked dependency would run, and what to do after an incident | Shipped 2026-12-26, one check open |
| 1.24 | Proof in public: replays, incident pages, confirmed cases | Started: attack pages shipped 2026-12-26 |
| 1.25 | Protecting people who code with AI: agent settings, hidden text, new names, CI secrets, private names | Shipped 2026-12-26 |
| 1.25.1 | Commands inside Claude Code skills, commands and agents | 2026-12-27 |
| 1.26 | Only security warns or blocks, and a failed lookup is never reported as clean; two more attacks explained | 2026-12-27 |
| 1.26.1 | Installs written in other ways (workspaces, flags, aliases, `create`) are checked too, for npm, Yarn, pnpm and Bun | 2026-12-27 |
| 1.27.0 | The install hook in Codex and Gemini CLI, with the lock file, the scripts and the packages an install would bring. A result that was not checked is never called clean | 2026-12-28 |
| 1.28.0 | `audit-project` answers allow, warn or block before an install from a lock file, and the MCP server uses about a tenth of the memory while idle | 2026-12-30 |
| Later | Post-quantum inventory (CBOM), CRA pack, the site in EU languages, injection paths in your own code | Later |

Version numbers moved twice. 1.19 to 1.21 shipped the install hook, signed updates and the plugin, which were not in the first plan. Then, on 25 December 2026, the plan was refocused on supply-chain attacks: the CBOM, the CRA pack and the translated site moved to Later.

---

## 1.16: A sturdier MCP server (shipped)

- [x] Answers `ping`; long scans no longer block other calls; cancelled requests get no late reply
- [x] Protocol version negotiation (`2025-06-18`, `2025-03-26`, `2024-11-05`)
- [x] Usage guidance in the server `instructions`, no more "MANDATORY" in tool descriptions
- [x] Tool titles and read-only annotations
- [x] Compact responses (about 60% fewer tokens)
- [x] Released and published to the MCP Registry

---

## 1.17: Early warning (shipped)

Today depguard knows a release is malicious once an advisory exists. Most hijacks of popular packages (chalk/debug, Shai-Hulud, nx) were live for hours before that. 1.17 looks for the signs a hijack leaves behind, on the day of publication.

### Hijack signals in `guard`
Each one compares a new release with the package's own history, so a package is only measured against itself.
- [x] **Provenance regression:** the release lacks the npm provenance attestation that earlier releases had. Moving to trusted publishing is not a signal.
- [x] **New install script:** `preinstall`, `install` or `postinstall` appears for the first time.
- [x] **New publisher:** the release was published by an account that never published this package before.
- [x] **Dormant resurrection:** first release after more than a year, counted only together with another signal.
- [x] **New code:** a critical pattern absent from the previous version, or an obfuscated line injected into a readable file (tarball diff).
- [ ] The same signals in `audit` and `audit-project`. Today they run in `guard`, the install hook and `depguard mcp`.

Output: a `signals` list with plain-language facts and a combined level (`none` / `notice` / `review`). `guard` returns `warn` on `review`; it never returns `block` without an advisory.

### Watch
- [x] Runs every six hours over new releases of popular npm packages and of the npm-based servers in the official MCP Registry.
- [x] **Runs in a private repository.** Signal lists never appear in public logs.
- [x] Each release in `review` opens a private issue with the facts, the diff and a ready report for npm security and the maintainer.

### Sealed log
- [x] Each run's signal list is hashed (SHA-256) and only the hash is committed to the public repository.
- [x] Signals that turn out to be benign are never published.
- [ ] First end-to-end private report to npm security and a maintainer (no release has reached `review` yet).

### Early warning page on depguard.dev
- [x] [/early-warning](https://depguard.dev/early-warning), in English and Portuguese: the install-time check, the exact rules, the watch numbers, the measured precision and the sealed log.
- [ ] Confirmed cases: shown only once an official advisory confirms one, with depguard's first signal time, the advisory time and that day's sealed hash. The section is hidden while there are none.

### Measurement
- [x] False-signal rate on real releases: 1,078 releases from 8 to 22 December 2026, 948 code-diffed, 0 rated `review`, 3 notices. Published on the site.
- [x] Replay over reconstructed past hijacks (the malicious tarballs are no longer on npm), which led to the code-diff signal.
- [ ] Publish the replay results per incident on the site.

---

## 1.18: MCP server audit (`depguard mcp`, shipped)

AI agents now install and run third-party MCP servers with access to email, files, cloud keys and source code. 1.18 audits the MCP servers configured on the machine.

### What it reads
- [x] Claude Code (`~/.claude.json`, project `.mcp.json`), Claude Desktop, Cursor, VS Code, Windsurf and Gemini CLI.

### What it checks, per server
- [x] **Known-malicious package or version** (advisory database). The only check that may say "malicious".
- [x] **Package that does not exist** on npm, or that does not look like an MCP server and is not in the MCP Registry.
- [x] **Unpinned version** (`npx -y`, `@latest`, ranges), with the exact version to pin.
- [x] **Release signals** from 1.17 and **lookalike names** of well-known servers.
- [x] **Secrets in plain text** in the config (masked in the report).
- [x] **Remote servers over plain HTTP.**
- [x] **Hidden instructions** in package code, tool descriptions included: invisible text only. Visible sentences are not judged, because it cannot be done without false alarms.

### What it tells the user
- [x] For each finding: the risk in plain language and the exact change to make.
- [ ] If a server was malicious: which credentials it could reach and in what order to rotate them (see 1.23).

### Surfaces
- [x] `depguard-cli mcp` (CLI) and `depguard_mcp_audit` (MCP tool). Exit code 2 on a high finding.
- [ ] SARIF output for CI.
- [ ] Included in `audit-workspace` for `.mcp.json` files in cloned repos.
- [ ] Claude Code Skills (`SKILL.md` plus bundled scripts) with the same model ([#65](https://github.com/mopanc/depguard/issues/65)).

---

## 1.19 to 1.21: Protection that does not depend on the agent (shipped)

- [x] **One command:** `npx depguard-cli@latest` checks the machine and offers the setup (1.19).
- [x] **Claude Code install hook:** every `npm`, `pnpm`, `yarn` and `bun` install and `npx -y` run is checked before it executes, at no context cost (1.19).
- [x] **Smaller MCP footprint:** 6 security tools listed by default, about 1,100 tokens instead of 4,100; all of them stay callable (1.19).
- [x] **Signed daily updates of the advisory database:** a pinned install learns new advisories the next day; Ed25519 signature, SHA-256 pinned deltas, anti-replay, off with `DEPGUARD_OFFLINE=1` (1.20).
- [x] **Claude Code plugin:** `/plugin install depguard --marketplace mopanc/depguard#plugin` installs the hook and the MCP tools together, pinned to the same version, and updates with each release (1.21).

---

## 1.22: Hold back releases that are too new (shipped)

The hijacks of chalk/debug, Shai-Hulud and nx were caught and pulled from npm within hours. Almost everyone who was hit installed a malicious version in that window. A short wait before installing a brand-new release stops most of these attacks, including ones nobody knows about yet. npm, pnpm and yarn now offer such a wait, but it is off by default, and AI agents run `npm install pkg@latest` without it.

### Release cooldown in `guard` and the install hook
- [x] A release younger than the cooldown is reported as a fact ("published 3 hours ago"), with the previous version to pin instead. Default 24 hours (on 70 popular packages it held back about 1 install in 25; 72 hours, about 1 in 7), set with `--min-age` or `DEPGUARD_MIN_AGE`.
- [x] The hook asks before installing it; `--block` turns that into a refusal. A release that is both new and carries hijack signals is always asked about.
- [x] Exceptions for packages you publish yourself, and for security fixes: when the new release fixes an advisory that affects the version you have, depguard says so instead of asking you to wait.
- [ ] A precision test: the most popular packages at their current version must not be held back once they are older than the cooldown.

### Is the project protected?
- [x] `depguard check` (new) reads the project and says, as facts: whether npm, pnpm or yarn has a release cooldown configured, whether install scripts are allowed, whether the lock file is committed, and whether CI installs with `npm ci`. Each item with the one line that turns it on.

### GitHub Action
- [x] [`mopanc/depguard-action`](https://github.com/mopanc/depguard-action) on the GitHub Marketplace: `exposure` fails the job on a known-malicious version, and findings go to the Security tab as SARIF. Pinned by version, no secrets needed.
- [ ] The cooldown applied to lock file changes in a pull request, which also covers indirect dependencies.

---

## 1.23: What could a hijacked dependency reach? (shipped)

After an incident, the hard question is not "was the package installed?" but "what could it touch?". In a project that handles money or personal data, that decides which credentials to rotate and whether data may have left.

The first plan was to answer with what each package's code does today (network, files, environment variables). Measured on 3,870 package versions from 17 real projects, that answer gives false comfort: 70% of them use none of those, and that includes almost every package hijacked in the September 2025 chalk/debug attack. A hijacked release brings its own code, and in Node.js any loaded module can read every environment variable and use the network. What does differ is **where a package runs**, so 1.23 answers with that.

### `depguard reach`: before an incident
- [x] For one package or the whole project, where a hijacked release would run: at install, in build and test tools, in the application, or in the browsers of its users. Each with the import path that leads there.
- [x] The secrets in that place, by name and kind only: `.env` files and the credential files of the account. Values are never reported.
- [x] A package with no import path found is reported as unknown, never as unreachable.
- [x] Checked against reality: the packages Node.js loads in Express, Nest, Next.js and Vite projects must all be predicted.

### `exposure`: after an incident
- [x] For each malicious version found: since when it is on disk, where it could run in that project, and the credentials to rotate in order, starting with isolating the machine. Some worms erase the home folder when a stolen token is revoked.

### A change in what a package can do
- [ ] A package that never used the network and now does is a fact worth showing. It joins the hijack signals in `guard` once its false-signal rate is known. First measurement, on 977 consecutive releases of 164 popular packages: 1 started using the network, 1 started running commands. Still to measure: the MCP servers on the watch.

---

## 1.24: Proof in public

Trust in a security tool comes from showing what it catches and what it misses.

- [x] **How attacks work**, for everyone: [eight kinds of attack](https://depguard.dev/attacks) with real cases, in English and Portuguese, and the chalk and debug case hour by hour.
- [ ] **Full case pages** for Shai-Hulud and TanStack, with the same model.
- [x] **Hijacked versions that only OSV lists**, such as `posthog-js@1.297.3`: imported and refreshed every day.
- [ ] **Whole packages that only OSV lists**: about 24,000 besides token-farming spam, to review before importing.
- [ ] **Replays of past attacks**, published per incident: what the cooldown, the hijack signals and the advisory check would each have done, with times. Misses are published too.
- [ ] **Incident pages** on depguard.dev, published within hours of a confirmed attack: the affected versions, the one command to check, and what to rotate.
- [ ] **Traces that worms leave on disk** (for example Shai-Hulud's workflow files), from a reviewed list with a source for each one, never guessed.
- [ ] **Confirmed cases** on the early warning page, once an official advisory confirms a release that depguard flagged first, with both times and that day's sealed hash.
- [ ] **Public numbers** with no telemetry: npm downloads, repositories using the GitHub Action, checks run on depguard.dev.

---

## Later

Kept, not dropped. Each one starts once 1.22 to 1.24 are done.

### Post-quantum cryptography inventory (CBOM)
Quantum computers that break today's public-key cryptography do not exist yet. The near-term risk is "harvest now, decrypt later". The EU roadmap asks Member States to start migrating by the end of 2026, critical infrastructure by 2030 and everything by 2035.
- [ ] Detect RSA, ECDSA, ECDH, DH and DSA usage in project code and dependencies, emit a CycloneDX 1.6 CBOM, and give the NIST replacement (ML-KEM, ML-DSA) with its Node.js support status. An inventory, never "quantum-proof".

### Cyber Resilience Act pack
The CRA's vulnerability reporting obligations apply since 11 September 2026; most other requirements, including SBOMs, from 11 December 2027.
- [ ] One command that produces the SBOM, the VEX statements and a vulnerability summary as a single bundle ready to hand over.

### depguard.dev in the languages of the EU
The home page (with the FAQ), Docs, Early warning and Contact in the 24 official languages of the EU. The changelog, articles and ranking stay in English.
- [ ] One source per language in `site/i18n/<lang>/`, with a build script that generates `docs/<lang>/index.html`; `npm run check` fails if the generated files are out of date.
- [ ] A test that compares each translation with English (same sections, anchors, commands and links), so no page is ever half-translated.
- [ ] Links that stay in the reader's language, `hreflang` and the sitemap, a language menu, and one glossary of security terms per language.
- [ ] Pages translated with AI help say so and link to an issue for corrections. First step: English and Portuguese on the new structure, looking exactly as today.

### Injection paths in your own code
- [ ] Specific, checkable paths from a request input to a dangerous sink (SQL query, `child_process`, `eval`), always shown in full so the developer can confirm. Starts only after 1.23, which builds the code reading it needs.

---

## Distribution and reach

- [x] npm (published from GitHub Actions with OIDC and provenance), official MCP Registry, Glama, awesome-mcp-servers
- [x] **Claude Code plugin** with the install hook and the MCP tools (1.21)
- [ ] Plugin commands such as `/depguard:was-i-hit`
- [ ] Smithery and mcp.so listings
- [ ] **Remote MCP at depguard.dev/mcp** with the registry-only tools (`guard`, `audit`, `should_use`), so it works in claude.ai and other web clients without installing anything.
- [ ] Incident pages on depguard.dev (see 1.24).

---

## Public statistics (no telemetry)

Users' results stay on their machines. What the site can show comes from depguard's own infrastructure:
- [x] **Watch:** packages watched, releases checked and code diffs, on /early-warning.
- [ ] Signals later confirmed and median lead time, once there is a confirmed case.
- [ ] **Website checker:** packages checked per day on depguard.dev, counted server-side with no personal data.
- [ ] **Reach:** npm downloads, GitHub stars, site visits (cookieless Cloudflare Web Analytics).

---

## Parked

Kept for later, not scheduled:
- PyPI, Cargo and Go support.
- Policy engine (`.depguard.yml`) and team server mode.
- Remediation constraint solver and reachability analysis.

---

## Get involved

- **Report a false positive:** open an issue. It is treated as a bug and fixed first.
- **Report an attack pattern or a suspicious release:** open a security advisory on the repository (private) rather than a public issue.
- **Contribute:** see [open issues](https://github.com/mopanc/depguard/issues); every PR runs `npm run check`.
