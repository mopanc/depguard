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

## 1.16: A sturdier MCP server (in review, [#79](https://github.com/mopanc/depguard/pull/79))

- [x] Answers `ping`; long scans no longer block other calls; cancelled requests get no late reply
- [x] Protocol version negotiation (`2025-06-18`, `2025-03-26`, `2024-11-05`)
- [x] Usage guidance in the server `instructions`, no more "MANDATORY" in tool descriptions
- [x] Tool titles and read-only annotations
- [x] Compact responses (about 60% fewer tokens)
- [ ] Release, then move the MCP Registry entry to 1.16.0

---

## 1.17: Early warning (catch hijacks before the advisory)

Today depguard knows a release is malicious once an advisory exists. Most hijacks of popular packages (chalk/debug, Shai-Hulud, nx) were live for hours before that. 1.17 looks for the signs a hijack leaves behind, on the day of publication.

### Hijack signals in `guard` and `audit`
Each one compares a new release with the package's own history, so a package is only measured against itself.
- [ ] **Provenance regression:** the release lacks the npm provenance (Sigstore) attestation that earlier releases had, or it was built from a different repository or workflow.
- [ ] **New install script:** `preinstall`, `install` or `postinstall` appears for the first time.
- [ ] **New publisher:** the release was published by an account that never published this package before.
- [ ] **Dormant resurrection:** first release after a long silence, combined with one of the signals above.
- [ ] **New network or obfuscated code** in the tarball compared with the previous version (reusing the 1.6 code analysis on the diff, not the whole package).

Output: a `signals` list with plain-language facts and a combined level (`none` / `notice` / `review`). `guard` may return `warn` on strong combinations; it never returns `block` without an advisory.

### Daily watch
- [ ] Runs every day over new releases of the most-downloaded npm packages and of every npm-based server in the official MCP Registry.
- [ ] **Runs in a private repository.** Signal lists never appear in public logs.

### Sealed log (proof without accusation)
- [ ] Each day's signal list is hashed (SHA-256) and only the hash is committed to the public repository. Nobody can read the names, but anyone can later verify what depguard had recorded and when.
- [ ] Strong signals are reported privately to npm security and to the maintainer, following coordinated disclosure.
- [ ] Signals that turn out to be benign are never published.

### "Caught early" page on depguard.dev
- [ ] Lists only cases **confirmed by an official advisory**, each with: package and versions, time of depguard's first signal, time of the public advisory, the lead time, and the sealed hash of that day so anyone can check it.
- [ ] Starts empty and says so. It is never filled with old incidents presented as catches.

### Before any of this is public: backtest
- [ ] Replay the signals over past hijacks (chalk/debug, Shai-Hulud, nx, ua-parser-js, event-stream) to measure how many would have been caught and how early.
- [ ] Run the same signals over a large sample of ordinary releases to measure the false-signal rate.
- [ ] Publish both numbers on the site, whatever they are.

---

## 1.18: MCP server audit (`depguard mcp`)

AI agents now install and run third-party MCP servers with access to email, files, cloud keys and source code. These servers have already been weaponised: in 2025 a malicious MCP server on npm copied users' emails. 1.18 audits the MCP servers configured on the machine.

### What it reads
- [ ] Claude Code (`~/.claude.json`, project `.mcp.json`), Claude Desktop, Cursor, VS Code, Windsurf, and `.mcp.json` / `.cursor/mcp.json` files inside projects.

### What it checks, per server
- [ ] **Known-malicious package or version** (advisory database). The only check that may say "malicious".
- [ ] **Unpinned version:** `npx -y package` without a version runs whatever is latest, so a safe server today can be replaced tomorrow.
- [ ] **Package signals** from 1.17: provenance, install scripts, package age, a name close to a well-known server.
- [ ] **Secrets in plain text** in the config (API keys and tokens in `env` or `args`).
- [ ] **Remote servers over plain HTTP.**
- [ ] **Hidden instructions** in tool descriptions (prompt-injection patterns), reported as INFO unless clearly hostile.

### What it tells the user
For each finding, in plain language:
- [ ] **What could happen:** data theft, key theft, a silent swap to a malicious version, an agent steered by hidden instructions.
- [ ] **How to fix it:** the exact line to pin a version; moving a secret to an environment variable; which file and entry to delete to remove a server.
- [ ] **If a server was malicious:** which credentials it could reach and in what order to rotate them (see 1.20).

### Surfaces
- [ ] `depguard-cli mcp` (CLI), `depguard_mcp_audit` (MCP tool), SARIF output for CI.
- [ ] Included in `audit-workspace` for `.mcp.json` files in cloned repos.
- [ ] Claude Code Skills (`SKILL.md` plus bundled scripts) follow with the same model.

---

## 1.19: Post-quantum cryptography inventory (CBOM)

Quantum computers that break today's public-key cryptography do not exist yet. The near-term risk is "harvest now, decrypt later": encrypted data captured today and decrypted once they do. The EU roadmap asks Member States to start migrating by the end of 2026, critical infrastructure by 2030 and everything by 2035. Every migration starts with the same question: **where do we use quantum-vulnerable cryptography?**

- [ ] Detect RSA, ECDSA, ECDH, DH and DSA usage in project code (`node:crypto`, WebCrypto) and in dependencies (`node-forge`, `jsrsasign`, `elliptic`, `jose`/`jsonwebtoken` with RS*/ES* algorithms, TLS and SSH libraries).
- [ ] Emit a CycloneDX 1.6 CBOM (cryptographic assets) alongside the existing SBOM.
- [ ] For each finding: where it is, what it protects if that can be told, and the NIST post-quantum replacement (ML-KEM for key exchange, ML-DSA for signatures) with the Node.js support status.
- [ ] Positioning: an **inventory**, never "quantum-proof". depguard shows where the exposure is; it does not remove it.

---

## 1.20: After an incident, and the CRA

### Incident response for `exposure`
- [ ] When a machine or project is affected: the credentials the malware could reach (npm, GitHub, cloud CLIs, SSH, `.env` files in scanned projects) and the order to rotate them.
- [ ] Known indicators that worms leave on disk (for example Shai-Hulud's workflow files and data dumps) checked against the advisory, never guessed.

### Cyber Resilience Act pack
The CRA's vulnerability reporting obligations apply since 11 September 2026; most other requirements, including SBOMs, from 11 December 2027.
- [ ] One command that produces the SBOM, the VEX statements and a vulnerability summary as a single bundle ready to hand over.

---

## Distribution and reach

- [x] npm, official MCP Registry, Glama, awesome-mcp-servers
- [ ] Smithery and mcp.so listings
- [ ] **Claude Code plugin:** a `PreToolUse` hook that runs `guard` before any `npm install` / `yarn add` / `pnpm add` / `bun add` the agent attempts, so protection does not depend on the agent remembering. Ships with prompts such as `/depguard:was-i-hit`.
- [ ] **Remote MCP at depguard.dev/mcp** with the registry-only tools (`guard`, `audit`, `should_use`), so it works in claude.ai and other web clients without installing anything.
- [ ] Incident pages on depguard.dev, one per confirmed incident, with the affected versions and the `exposure` command to check.

---

## Public statistics (no telemetry)

Users' results stay on their machines. What the site can show comes from depguard's own infrastructure:
- [ ] **Daily watch:** releases analysed, signals raised, signals later confirmed, median lead time.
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
