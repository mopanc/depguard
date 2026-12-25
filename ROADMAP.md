# Roadmap

Where depguard is going in 2027, and the rules it follows to get there.

depguard answers two questions for developers and their AI agents: **"is this package safe to install?"** and **"was this machine hit?"**. The next step is to answer them earlier than anyone else, and to cover the new attack surface that AI agents bring with them (MCP servers, agent configs), without ever accusing an innocent package.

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
| 1.22 | Post-quantum cryptography inventory (CBOM) | Next |
| 1.23 | Incident response and the CRA pack | Planned |
| 1.24 | depguard.dev in the languages of the EU | Planned |

Version numbers moved: 1.19 to 1.21 shipped the install hook, signed updates and the plugin, which were not in the first plan, so the CBOM moved from 1.19 to 1.22 and incident response from 1.20 to 1.23.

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
- [ ] **Hidden instructions** in tool descriptions (prompt-injection patterns), reported as INFO unless clearly hostile.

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
- [x] **Smaller MCP footprint:** 6 security tools listed by default, about 1,100 tokens instead of 4,100; all 16 stay callable (1.19).
- [x] **Signed daily updates of the advisory database:** a pinned install learns new advisories the next day; Ed25519 signature, SHA-256 pinned deltas, anti-replay, off with `DEPGUARD_OFFLINE=1` (1.20).
- [x] **Claude Code plugin:** `/plugin install depguard --marketplace mopanc/depguard#plugin` installs the hook and the MCP tools together, pinned to the same version, and updates with each release (1.21).

---

## 1.22: Post-quantum cryptography inventory (CBOM, next)

Quantum computers that break today's public-key cryptography do not exist yet. The near-term risk is "harvest now, decrypt later": encrypted data captured today and decrypted once they do. The EU roadmap asks Member States to start migrating by the end of 2026, critical infrastructure by 2030 and everything by 2035. Every migration starts with the same question: **where do we use quantum-vulnerable cryptography?**

- [ ] Detect RSA, ECDSA, ECDH, DH and DSA usage in project code (`node:crypto`, WebCrypto) and in dependencies (`node-forge`, `jsrsasign`, `elliptic`, `jose`/`jsonwebtoken` with RS*/ES* algorithms, TLS and SSH libraries).
- [ ] Emit a CycloneDX 1.6 CBOM (cryptographic assets) alongside the existing SBOM.
- [ ] For each finding: where it is, what it protects if that can be told, and the NIST post-quantum replacement (ML-KEM for key exchange, ML-DSA for signatures) with the Node.js support status.
- [ ] Positioning: an **inventory**, never "quantum-proof". depguard shows where the exposure is; it does not remove it.

---

## 1.23: After an incident, and the CRA

### Incident response for `exposure`
- [ ] When a machine or project is affected: the credentials the malware could reach (npm, GitHub, cloud CLIs, SSH, `.env` files in scanned projects) and the order to rotate them.
- [ ] Known indicators that worms leave on disk (for example Shai-Hulud's workflow files and data dumps) checked against the advisory, never guessed.

### Cyber Resilience Act pack
The CRA's vulnerability reporting obligations apply since 11 September 2026; most other requirements, including SBOMs, from 11 December 2027.
- [ ] One command that produces the SBOM, the VEX statements and a vulnerability summary as a single bundle ready to hand over.

## 1.24: depguard.dev in the languages of the EU

Made in Portugal, built for European rules: the pages a new user reads should be in their language. The home page (with the FAQ), Docs, Early warning and Contact, in the 24 official languages of the EU. The changelog, articles and ranking stay in English, because they change every week.

- [ ] **One source per language.** Today English and Portuguese sit side by side in one file, which does not scale to 24. Translated pages move to `site/i18n/<lang>/` (one HTML fragment per page plus `strings.json` for the menu, footer, titles, descriptions and the few strings set from JavaScript). A build script generates `docs/<lang>/index.html` and the redirects; `npm run check` fails if the generated files are out of date.
- [ ] **No half-translated pages.** A test compares each translation with English: same sections, same anchors, same commands and links. A section added in English fails CI until every language has it.
- [ ] **Links that stay in the reader's language.** Links to a translated page go to `/<lang>/...`; links to English-only pages go to English. `hreflang` on every page and the sitemap list each language version.
- [ ] **A language menu** in the header, opening the same page in the chosen language.
- [ ] **One glossary of security terms** per language (malware, lock file, advisory, exposure), so a term is never translated two ways.
- [ ] **Honest about translation.** Pages translated with AI help say so and link to an issue for corrections. Portuguese is reviewed by the author.
- [ ] First step: the new structure with English and Portuguese only, looking exactly as today. Then the other 22 languages.

---

## Distribution and reach

- [x] npm (published from GitHub Actions with OIDC and provenance), official MCP Registry, Glama, awesome-mcp-servers
- [x] **Claude Code plugin** with the install hook and the MCP tools (1.21)
- [ ] Plugin commands such as `/depguard:was-i-hit`
- [ ] Smithery and mcp.so listings
- [ ] **Remote MCP at depguard.dev/mcp** with the registry-only tools (`guard`, `audit`, `should_use`), so it works in claude.ai and other web clients without installing anything.
- [ ] Incident pages on depguard.dev, one per confirmed incident, with the affected versions and the `exposure` command to check.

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
