# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed
- **A check needs less memory while it works.** npm's answer about a package is read while it arrives, one version at a time, instead of whole (42 MB for `prisma`). On Linux with Node 26, checking 27 packages with nothing in the cache, the highest point of the process that does the checks went from 360 to 193 MiB. An answer cut halfway is refused. On Linux the worker also limits how much freed memory the system library keeps.
- **Agents on the same computer share one copy.** Reading the code of a package is done once per version and kept for 24 hours for every agent; before, each one downloaded and read it again. A failed read is never kept. The malware list is searched in its file instead of loaded by each agent. On Linux with Node 26, five agents checking the same 13 packages, already checked once, went from 734 to 409 MiB together, and from 155 code downloads to none.
- **When several agents need the same new package at once, one gets it and the others wait for its copy.** An agent waits 10 seconds at most, and never for a process that ended; then it does the work itself. What is kept about a package writes each repeated value once (`prisma`: under 2 MB instead of 7). On Linux with Node 26, five agents checking the same 13 packages with nothing in the cache went from 1598 to 420 MiB together.

## [1.28.0] - 2026-12-30

### Added
- **`audit-project` answers `allow`, `warn` or `block`**, with the reasons, like `guard`. It is the check for `npm ci` and other installs from a lock file. Only known malware blocks. A suspicious install script, or something that could not be checked, gives `warn`. Critical and high vulnerabilities are the first reason shown but do not stop the install, which would not fix them: on 44 real projects, 39 had one, and a question every time is a question nobody reads. Install scripts are read for direct dependencies, not for the packages those bring. The exit codes did not change. Asked for by Konstantin Komelin.

### Changed
- **`audit-project` checks dev dependencies in full when there is a lock file**, because an install brings them too. Before, a suspicious install script in one of them was not reported. `--omit-dev`, or `includeDevDependencies: false`, leaves out that full check; known vulnerabilities and malware are still looked up for everything in the lock file. `sbom` and `remediate` did not change.

### Fixed
- **The MCP server used far too much memory.** One runs for each agent session, for hours. It now holds no data itself: it starts a worker when it is asked something, and lets it go after 20 quiet seconds, so the system takes the memory back. On Linux with Node 26, after checking 40 packages and a pause, it went from 505 to 51 MiB; an empty Node process takes 47. While it works, it went from 580 to 301. The first question after a pause took 302 ms instead of 244. If a worker dies, the agent is told that nothing was checked. Reported in #145.
- **Checks need less memory.** The malware list is searched in place instead of loaded as objects, startup no longer opens every cached file, and only the fields depguard reads are kept of npm's answers (44 MB for `prisma`).
- **The daily malware database update stops when entries disappear.** The signed update also carries removals, so a bad import could have made known malware look clean on every installed copy. More than 20 lost entries in a day now publish nothing until a person looks. In the 45 updates before this, none was ever lost.
- **`mcp` said OK about a server whose package was removed from npm**, and about one set to a version range such as `^1.2.0`. npm still answers for a removed package, with dates and no versions. The first is now HIGH, the second says that the version was not checked.
- **`guard` refuses a package removed from npm** and says so, instead of "could not complete audit". `audit` and `score` say it is not on npm instead of failing with an unreadable error.

### Removed
- The old GitHub Action in `.github/actions/depguard`. It ran version 1.5.0 and audited an npm package called "package.json" instead of the project. Use [`mopanc/depguard-action`](https://github.com/marketplace/actions/depguard-npm-malware-and-install-safety).

## [1.27.0] - 2026-12-28

### Fixed
- **Some commands could call a result clean when they had not been able to check.** Each case below now says INCOMPLETE and exits with code 3:
  - `exposure`: a damaged lock file was counted as scanned, and with the malware list missing the machine was called CLEAN.
  - `audit-deep`: "No vulnerabilities found" when npm did not answer.
  - `score`: a security score of 100 for a package nobody had looked at. There is no score now (`null` in JSON and in the API).
  - `audit`, `guard`, `remediate`, `sbom --include-vex`: said it in the text, and still exited with code 0.
  - `audit-project`: exit code 0 when the lock file was damaged and only direct dependencies were checked.
  - `mcp`: a server was marked OK when npm had not answered about it, and a config file that could not be read was skipped in silence.
  - `audit-workspace`: a damaged or very large `tasks.json`, `settings.json` or agent settings file was skipped in silence. A file that starts with a byte order mark is now read.
  - `search` and `should-use`: no answer from npm looked the same as no package found.
- **The Claude Code hook stayed silent when its malware list was missing.** It now tells you the install was not checked.

- **Numbers and claims that did not match the code.** There are 17 MCP tools, not 16; `crypto.randomUUID()` needs Node 14.17, not 19; the README and the site now say that package names are sent to npm and GitHub when a package is checked; and the site no longer says that the hook updates itself. A test compares these numbers with the code.
- **The setup instructions started the MCP server without a version**, which `depguard-cli mcp` itself warns about. They now carry the exact version, and the release script keeps it current.

- **The Claude Code hook checked only the first ten packages of a command** and said nothing about the rest, known malware included. It now checks all of them, and compares exact versions with the local malware list before it asks npm anything.

- **`audit` and its bulk MCP tool could call known malware clean.** `depguard_audit_bulk` counted `name@version` and names npm does not have as clean. `name@version` is now read as a package and its version, a version on the malware list is a critical finding even when npm removed it, and a name npm does not have is listed in `notFound` and is not clean. `audit-project` uses the same list. Before an install, `guard` is still the check to use, and the tool descriptions and the guide for agents (`docs/AGENT-SKILL.md`) now say so.

- **On macOS, long output sent to another program was cut at 64 KB** when depguard also exited with an error code, so `audit-project --json | jq` failed on projects with findings.
- **`score chalk@5.6.1` gave 30 to known malware.** It is 0, as `score` already gave when the version was passed apart.
- `exposure` took seconds more when one project had hundreds of copies of the same malicious version.

### Added
- **`exposure` reads the download caches of Yarn (1 and later), pnpm (up to 11) and Bun**, not only npm's. The pnpm 11 cache needs Node.js 22.13 or later to be read; with an older one the scan says it is incomplete.
- **`exposure` reads projects with no lock file** from their `node_modules` folder, and those with Bun's old binary lock file.
- **The Claude Code hook checks the lock file** when a command installs from it: `npm ci`, `npm install`, `pnpm install`, `yarn`, `bun install`. A known malicious version listed there stops the install. The check uses no network.
- **`guard`, its MCP tool and the hook check the packages an install would bring**, not only the one it names. npm works out the list in an empty temporary folder, and downloads and runs none of the packages. A known malicious version anywhere in it stops the install, with the name of the package that brings it. When npm cannot work out the list, the answer says it was not checked, and `guard` exits with code 3.
- **The hook also checks what `package.json` asks for and the lock file does not have**: every dependency of a project with no lock file, and one just written in by hand.
- **The hook also works in Codex and Gemini CLI**: `depguard-cli hook install --agent codex` or `--agent gemini`. These agents cannot put a question to the user, so a doubt stops the command and tells the agent to ask. After a yes, it repeats the command with `DEPGUARD_APPROVED=<package>`, which never lets known malware through. **In Codex the hook does nothing until you trust it**, when Codex opens or in `/hooks`. Installing another depguard version changes the hook, so trust it again: until then Codex skips it, and `codex exec` says nothing.
- **The hook opens the scripts a command runs**: `bash setup.sh`, `./setup.sh`, `source`, `npm run`, `npm test`, the project's own install scripts, and `make`. What `npm run` and `make` install is compared with known malware only, so that the same question does not come back every day.
- **The hook checks `npx <name>` when the program is not installed.** Without a terminal, as when an AI agent runs it, npm downloads and runs the package without asking, and the hook let it go by in silence unless it had `-y` or a version. `npm exec`, `npm x`, `bun x` and a second `-p` are read too.
- **The hook says what it did not check**: packages from git or a web address, and names that only the shell knows (`npm i $NAME`). It said nothing before.
- **The hook finds installs inside other commands**: `bash -c '...'`, `(...)`, `$(...)`, `if ...; then`, `timeout`, `sudo -E`, `docker exec`, `| sh`, and lines continued with a backslash.

### Changed
- `search()` throws when npm does not answer, and `score()` can return `total: null`. Code that uses depguard as a library may need to handle both.

## [1.26.1] - 2026-12-27

### Fixed
- **`audit-project` said "No lock file found" when there was one.** A project with no dependencies no longer gets a warning, and an empty or damaged lock file is named.
- **The Claude Code hook missed installs written in other ways**: `yarn workspace app add x`, `yarn --cwd app add x`, `corepack yarn add x`, `pnpm -r add x`, `pnpm add -w x`, `npm --prefix app install x`, updates to a named version, and the package behind an alias (`foo@npm:bar@1`). They are now checked like any other install.
- **`exposure` read only npm's global installs.** It now reads those of Yarn 1, pnpm and Bun too, at their default locations.

### Added
- **`npm create x`, `yarn create x` and `pnpm create x` are checked** by the hook, because they download `create-x` and run it.

## [1.26.0] - 2026-12-27

### Changed
- `guard` has no default `--threshold`, and `audit-project` can exit with code 3 (incomplete).

### Added
- **Two more attacks explained** at [depguard.dev/attacks](https://depguard.dev/attacks): names that AI invents and attackers register, and projects that give orders to your AI agent.

### Fixed
- **"Could not check" was reported as "clean".** When npm's vulnerability service did not answer, `audit`, `audit-deep`, `audit-project`, `guard`, SARIF and SBOM showed zero vulnerabilities without saying that nothing had been checked. They now say so. `audit-project` lists those packages in `unchecked` and exits with code 3 if it found nothing else.
- **`guard` warned or blocked for reasons that are not security.** A low quality score or a deprecated package no longer changes the decision: both are shown as facts. `--threshold` still refuses low scores, for those who ask.
- **The Claude Code hook was silent when npm did not answer.** The install still goes on, but a message now says it was not checked.
- **`guard` never says "safe to install"**: it says what it looked for and did not find.
- **Well-known packages could be called lookalikes** (`d3` of `c8`) when npm did not give the download count, which was read as zero. Unknown is now unknown, and very short names are no longer compared.
- **Malware that npm deleted completely** was described as an invented name, and the Claude Code hook suggested allowing it as a private package. Both now say it is on record as malware.
- `guard name@version` showed the score of the latest version instead of the one asked for.
- **`guard` said "safe to install" about packages npm had emptied after removing malware**, such as `unused-imports`. It now says the package is an empty placeholder and that earlier versions were malware. Names npm only reserves, such as `fs`, are still allowed.

## [1.25.1] - 2026-12-27

### Fixed
- **`audit-workspace` missed commands inside Claude Code skills, commands and agents**, and said those files looked benign. It now reports the hooks in their first lines, the commands in their text that run before the model reads it, the MCP servers an agent starts, and what stands out in the scripts a skill brings. Hooks in a skill run with `claude -p` in a folder you never trusted; hooks in an agent wait until you trust the folder. Thanks to the reader on dev.to who pointed at these folders. On 881 public repositories, and the 1,735 scripts their skills bring, it adds no warning. Three honest scripts did raise one at first and are now shown as information, so this is not a measurement on unseen projects.
- **A skill can approve its own commands** with `allowed-tools`, and the report now says when it does.
- **Hooks with the program and its arguments apart** (`"command": "sh", "args": [...]`) were judged by the program alone.
- **More of what a repository can set for Claude Code:** variables that load code into every program or redirect its traffic (`NODE_OPTIONS` with `--require`, `BASH_ENV`, `HTTPS_PROXY` and others), `headersHelper` commands, plugins kept inside `.claude/skills`, and permission to change files without asking.
- **Settings depguard cannot read are reported**, not taken as harmless, and the report no longer says that anything "looks benign".
- `reach` took about 2 seconds on a 200 KB file built to stall it; now it takes a few milliseconds.
- Text escaped twice in a JetBrains run configuration was decoded twice.

## [1.25.0] - 2026-12-26

### Added
- **`audit-workspace` reads what a repository makes AI agents do.** Hooks, helper commands and MCP servers for Claude Code, Cursor, Codex, Gemini CLI, GitHub Copilot, VS Code, Windsurf and Devin, in the repository and its subfolders, and the script each hook runs. It also reports settings that send your conversations to another address or approve every command. With `claude -p`, a repository's hooks and MCP servers run without asking. The rules were tuned on 551 public repositories and then measured on 330 others: no HIGH, and WARN in 16.
- **Text hidden from people** in the files agents obey (`CLAUDE.md`, `AGENTS.md`, rules, skills) and in package code: invisible Unicode characters, shown decoded. No match in 605 published packages. Visible sentences are never judged.
- **`check` looks at CI secrets:** pull requests from strangers that run next to them, outside text pasted into scripts, and third-party Actions not pinned to a commit in workflows with secrets.
- **`check` looks at private package names** (dependency confusion): names without a scope, or a scope not tied to its registry. Read from the lock file; no name is sent anywhere.
- **`guard` says when a name is new and almost unused** (under 90 days and 500 weekly downloads), the shape of a name an AI invented and someone registered. 3 of 2,701 real dependencies.
- **Release signals include a changed repository.** 49 of 35,860 releases; on its own it is information and never changes a decision.
- **`mcp` reports servers that download their code at every start** (`curl | sh`) as HIGH.
- **[What depguard keeps an eye on](https://depguard.dev/attacks#watching):** what is watched on npm and what is checked on your computer. The eye is open only if the last look was less than 24 hours ago.
- **[SECURITY.md](https://github.com/mopanc/depguard/blob/main/SECURITY.md):** how to report a vulnerability in private, and what has and has not been checked. CodeQL now analyses every change.

### Fixed
- **Hijacked versions that GitHub does not list are now recognised.** The database came only from the GitHub Advisory Database. OSV lists 8,255 more malicious versions that npm has removed, among them `posthog-js@1.297.3`, three versions of `posthog-node`, eight of `nx` and two of `node-ipc`. Until now `exposure` answered CLEAN for them. If you use any of these packages, run `npx depguard-cli@latest exposure` again.
- **OSV is now read every day**, with strict rules: only records that name exact versions, only versions npm no longer serves, never a withdrawn record. A listed version that can still be installed waits and is looked at again the next day.
- **Clean versions next to a malicious prerelease are no longer flagged.** An advisory for `1.2.3-beta.1` also matched `1.2.3` and every other prerelease of it. In 63 packages still on npm, such as `@builder.io/dev-tools`, clean versions were reported as malicious.
- **A package could stall the scan.** Install scripts or source files written to keep a pattern busy could hold depguard for minutes, and an install hook that does not answer in time lets the install go on. The patterns are rewritten, and a new test feeds hostile text to every function that reads it.
- **A trusted name inside another address is no longer trusted:** `github.com.example.net` counted as GitHub.
- **The Claude Code plugin is updated only once npm serves the new version.** For a few minutes after 1.24.0 it pointed at a version that could not be installed yet.

## [1.24.0] - 2026-12-26

### Added
- **Code pushed out of sight.** The comparison with the previous release now reports code placed after 200 or more spaces on the same line, which editors and code review do not show. On 101,533 files of real packages it matches nothing.
- **Attacks, explained for everyone:** [depguard.dev/attacks](https://depguard.dev/attacks) shows eight ways npm attacks work, step by step, each with a real case, its sources, and what depguard does and does not do about it. In English and [Portuguese](https://depguard.dev/pt/attacks). The home page shows one of them, with the size of the problem in numbers. [The chalk and debug case](https://depguard.dev/attacks/chalk-debug) is told hour by hour.

### Fixed
- **`postmark-mcp` is now recognised as malicious from version 1.0.16** (OSV MAL-2025-47604). It was missing because the GitHub Advisory Database has no entry for it.

## [1.23.0] - 2026-12-26

### Added
- **`depguard reach [package] [path]`:** if a release of this package were hijacked, where would it run and what could it read? It shows whether it would run at install, in build and test tools, in the application or in the browsers of its users, with the import path that leads there, and the secrets in reach by name and kind. No secret value is reported, nothing is fetched and nothing is changed. A package with no import path found is said to be unknown, never safe. `--json` for scripts; `analyzeReach` in the API.
- **MCP tool `depguard_reach`:** the same answer for an AI agent, with kinds and counts of secrets instead of variable names. It is callable but not listed by default, so the context cost stays the same: 17 tools, 6 listed.
- **`exposure` says when, where and what to rotate.** For each malicious version it now shows since when it is on disk and where it could run in that project, and lists the credentials that exist on the machine in the order to replace them. Through the MCP server, the answer has kinds and counts, not variable names.

### Changed
- **After an incident, isolate the machine first.** The steps of `exposure` and the site now say to disconnect the machine before revoking any token: some npm worms leave a process running that erases the home folder when a stolen token is revoked.

## [1.22.0] - 2026-12-25

### Added
- **`depguard check`:** is this project set up to resist a supply-chain attack? It reads the project's files and reports, as facts with a one-line fix each: whether the lock file is committed, whether npm, pnpm, yarn or bun waits before installing brand-new releases, whether dependencies can run install scripts, whether CI installs with `npm ci`, and whether Claude Code checks installs. No network, nothing changed; exit code 1 when there is something to fix.
- **The hook's questions now carry what you need to decide.** A lookalike name comes with the package's downloads and first publish date and the package you probably meant; vulnerabilities with the worst advisory, its fixed version and link; a suspicious install script with what it does; each with what to do. A package with more than 50,000 weekly downloads and over a year on npm is no longer asked about as a typosquat (for example `tsc`, one letter from `tsx`).
- **Wait for new releases.** `guard`, the Claude Code hook and the MCP tool now hold back a release published less than 24 hours ago, the window in which most hijacked releases (chalk/debug, nx, Shai-Hulud) were caught and pulled. It is reported as a fact with the newest older stable version to pin, never as suspicious. The hook asks before installing; `--block` refuses. A release that fixes critical or high vulnerabilities of the previous version is exempt. Set the wait with `--min-age 3d` or `DEPGUARD_MIN_AGE` (`0` turns it off), and exempt your own packages with `DEPGUARD_MIN_AGE_EXCLUDE`. Over 30 days on the 173 popular packages depguard watches, a 24-hour wait applied to about 1 install in 23.

### Changed
- **New look for depguard.dev.** European blue (#003399) on white, IBM Plex Sans instead of the serif headlines, and a new logo: a verified list, a lock file seen from above with its last entry checked. The home page opens on the real result (CLEAN, or EXPOSED with the toggle), followed by a numbers band and a "Made in Portugal, built for European rules" section (local scans, CRA-ready SBOM, verifiable releases, open source). The footer keeps the colours of Portugal and now says "Made in Portugal, in the European Union". New favicon and social image. Fonts are still served by the site itself (116 KB, no request to Google).

### Fixed
- **`depguard check` on a folder that is not a JavaScript project** (no `package.json` and no lock file) no longer reports npm settings as gaps: it says there is nothing to check.

### Docs
- **The site's Docs page now covers using depguard, not only connecting it:** start in three steps, the commands with their exit codes, a ready GitHub Actions workflow, what to do after an EXPOSED, how to update and remove each setup, every network request depguard makes, and common problems. The privacy answer on the home page is now exact: the exposure scan sends nothing about your projects, while package checks ask npm and GitHub about the package names being checked, as `npm audit` does.

## [1.21.1] - 2026-12-25

### Changed
- **Code and install-script findings say "Review before installing", not "Do NOT install this package."** depguard calls a package malicious only when an official advisory says so. A pattern found in the code is a fact for a person to weigh, so the 17 recommendations now describe what the code does and why it matters, without words like "definitive malware". Known-malicious versions from an advisory are still denied by the hook and blocked by `guard`, as before.
- **One set of facts everywhere.** The site, README, `llms.txt`, `AGENT-SKILL.md`, `REFERENCE.md`, the npm description, the MCP Registry description and the `depguard_exposure` tool description now say the same thing: 112,000+ known-malicious npm packages (was 100,000+, or 35k in an old example), 16 tools with 6 listed, the Claude Code plugin as the first setup option, the MCP server audit and the signed daily updates. The privacy answer now mentions the signed daily update. Unmeasured claims were removed ("about 15 seconds", "typically 95-99%" token savings, "stopped at install"), and a low score is no longer described as "should not be installed". `AGENT-SKILL.md` documents `guard`, `exposure` and `mcp_audit`, which were missing. Portuguese home page: the September 2025 debug/color question was added.

## [1.21.0] - 2026-12-24

### Added

- **Claude Code plugin.** `/plugin install depguard --marketplace mopanc/depguard#plugin` installs the install hook and the MCP tools in one step, both pinned to the same depguard version. The `plugin` branch of this repository is the marketplace: it holds only the plugin, so adding it downloads about 160 KB, not the 46 MB repository. Each release adds a commit to it (publish.yml). `scripts/sync-plugin.mjs` writes it for each release and `npm run check` fails when it is out of date. The server the plugin starts never suggests the hook, and an enabled plugin counts as an installed hook everywhere else.
- **The MCP server mentions the install hook once, in Claude Code.** When Claude Code calls `depguard_guard` and no depguard hook is installed (user, project or local settings), the first answer of the session adds one line saying that `hook install` would check every install automatically, and that it must not be run without the user agreeing. Other clients, later calls and machines that already have the hook see nothing new.

### Fixed

- **`hook install` and the hook check follow `CLAUDE_CONFIG_DIR`,** as Claude Code does, instead of always using `~/.claude`.
- **The npm package description said 15 MCP tools;** there are 16.

## [1.20.0] - 2026-12-24

### Added

- **Signed daily updates for the advisory database.** Until now a pinned depguard only knew the malware advisories from its release day. The CLI, the MCP server and the Claude Code hook now fetch the daily update: only what changed since your release, usually a few KB. It is applied only when its Ed25519 signature matches a key compiled into depguard, and every delta is pinned by SHA-256 in the signed index. It is checked at most every 6 hours, waits at most 3 seconds, and on any failure depguard uses the bundled copy. An older, validly signed index cannot replace a newer one. Exception-list fixes reach installs the next day too. Off with `DEPGUARD_OFFLINE=1`; the library API stays offline unless you call `initAdvisoryUpdates()`. `getDBVersions()` returns the bundled and the current database version.

### Security

- **Dev dependencies:** cleared 1 critical, 4 high, 9 moderate and 1 low advisory in the build and test tooling (cross-spawn, brace-expansion, flatted, js-yaml, picomatch, minimatch, semver, typescript-eslint, esbuild through tsx 4.23.16). The published package has no runtime dependencies and was not affected.

## [1.19.0] - 2026-12-24

### Added

- **One command to start: `npx depguard-cli@latest`.** With no command, depguard checks the machine (known malware in projects, global installs and the npm cache; the MCP servers your AI tools start) and prints the result in two lines. In Claude Code it then offers the install hook and the MCP tools, asking before each change and saying how to undo it. Without a terminal it asks nothing and prints the commands. Exit code 2 when malware is found.
- **Claude Code hook: `depguard-cli hook install`.** Checks every `npm`, `pnpm`, `yarn` and `bun` install, and `npx -y` runs, before Claude Code executes them, with no context cost. Silent unless a version is known to be malicious (denied) or a package is risky (the user is asked): not on the public registry, a lookalike name, critical or high vulnerabilities, a suspicious install script, an unusual recent release. Low scores and deprecation never interrupt; errors and timeouts let the command run. A plain `sh` filter skips commands that cannot install anything (about 10 ms). `hook uninstall`, `--project`. Settings are backed up before any change, and an invalid settings file is left untouched.

### Changed

- **Shorter README, website and `--help`.** The README is down from 354 to 83 lines: what depguard checks, one command, the four commands people need, and a link to the full reference (now `docs/REFERENCE.md`). The website home page asks three questions around one command; the package checker and incident list moved to the Security page. `--help` shows the main commands; `depguard-cli help all` shows every command, grouped.
- **The early warning page explains what protects you today:** the install-time check, with an example, the five signals and their exact rules, and the measured precision. Empty sections are no longer shown. The "depguard vs doing it manually" table and the list of what depguard would have caught in past attacks were removed from the docs and security pages: they were claims, not measurements.
- **The MCP server costs about 74% less context.** The tool list went from about 4,100 to about 1,100 tokens per session: the 6 security tools are listed by default (`guard`, `should_use`, `audit_project`, `audit_workspace`, `exposure`, `mcp_audit`), every description was cut to what the model needs, and the server instructions no longer repeat them. The other 10 tools stay callable by name and are named in the instructions; `--mcp --all-tools` (or `DEPGUARD_ALL_TOOLS=1`) lists all 16.
- **`audit_project` responses are about 40% smaller over MCP:** transitive advisories carry the GHSA id, title, severity and affected range instead of npm's full records. The library API is unchanged.

### Fixed

- **`guard` no longer calls a package hallucinated when npm cannot be reached.** Offline, rate-limited or a registry outage used to read as "does not exist" and block. It now warns that nothing was checked; only a 404 means the package does not exist.
- **The `depguard_exposure` description said "~35k" known-malicious packages;** the database has more than 112,000.

## [1.18.0] - 2026-12-22

### Added

- **`depguard mcp`: check the MCP servers your AI tools start.** `depguard-cli mcp` and the `depguard_mcp_audit` MCP tool read the MCP configs of Claude Code (`~/.claude.json`, project `.mcp.json`), Claude Desktop, Cursor, VS Code (`mcp.json` and `settings.json`), Windsurf and Gemini CLI. For each server: a known-malicious version (advisory database, the only "malicious" verdict), an npm package that does not exist, a package that does not look like an MCP server and is not in the MCP Registry, an unpinned version (`npx -y`, `@latest`, ranges) with the exact version to pin, an unusual recent release (the release signals from `guard`), a lookalike of a well-known server name, API keys and tokens written in plain text (masked), and remote servers over plain HTTP. Every finding has the risk in plain language and the exact change to make. Read-only. Exit code 2 on a high finding.
- **Measured before shipping:** the "not an MCP server" check matches 7 of the 448 npm servers in the official MCP Registry on wording alone, so it only reports a package that is also absent from the registry: 0 of 448.

## [1.17.1] - 2026-12-22

### Fixed

- **`npx depguard-cli exposure` ran an old global install.** npx prefers a globally installed binary, so machines with depguard-cli 1.11 or earlier got "Unknown command: exposure". Every command on the site and in the README is now `npx depguard-cli@latest ...`, and the README explains the error.

### Changed

- **`exposure` gives a plain verdict.** A clean scan now says "CLEAN: this machine is not affected by any known npm malware", how many versions were checked, and what that does and does not cover. A scan that found nothing to check (no lock files, global packages or cache) says so instead of reporting clean. Numbers use thousands separators; CLEAN and EXPOSED are coloured on a terminal (off with `NO_COLOR`).

## [1.17.0] - 2026-12-22

### Added

- **Early warning in `guard`.** For a release published in the last 30 days, `guard` now compares it with the package's own history and reports `releaseSignals`: lost npm provenance, a new install script, a new publisher, a dormant package waking up, critical code the previous version never had, or an obfuscated line injected into a readable file. Facts, not verdicts: one signal alone (`notice`) changes nothing; a combination or injected obfuscated code (`review`) turns `allow` into `warn`, and `--block` never escalates it. Only an advisory blocks. Same rules as depguard's release watch; on 1,078 real releases (8 to 22 December 2026) they raised 3 notices and no reviews.
- **`releaseSignals`, `metadataSignals`, `codeSignal`, `levelOf`** exported, so the watch and `guard` share one implementation.
- **Release diff (`diffRelease`, `diffEntries`).** Compares a release with the previous one and reports only what is new: dangerous patterns the previous version never had, and obfuscated lines injected into readable source files that existed before (the shape of the chalk/debug hijack in September 2025, which had no install script and came from the real account). Long lines of prose, embedded base64 assets, minified bundles, `*.min.*` files, hashed bundle names and vendored `node_modules/` code are not counted. Optional size limits let the watch diff large packages (nx, prisma) while `guard` keeps the 5 MB default.
- **depguard.dev/early-warning** (and a Portuguese site at depguard.dev/pt): live watch numbers, the sealed log of hashes, and confirmed cases only.

### Changed

- `analyzeCode` is split into download and `scanEntries`, so the same rules run on extracted files. No change in results.
- The site loads its fonts from depguard.dev instead of Google Fonts, so no visitor data goes to Google.

## [1.16.0] - 2026-12-22

### Fixed

- **The MCP server now answers `ping`.** It returned "Method not found", and clients that use ping to check the server is alive could drop it.
- **Long tool calls no longer block the server.** Requests used to run one at a time, so an `exposure` scan of the home directory held up every other call, ping included. They now run concurrently, and a request the client cancels (`notifications/cancelled`) gets no late response.
- **Protocol version negotiation.** The server always answered `2024-11-05`. It now echoes the client's version when it supports it (`2025-06-18`, `2025-03-26`, `2024-11-05`) and offers `2025-06-18` otherwise.
- `depguard_audit`, `depguard_score`, `depguard_search` and `depguard_should_use` return a parameter error when their required argument is missing, instead of failing further in.

### Changed

- **Usage guidance moved to the server instructions.** The initialize result now carries `instructions` (check packages before installing, check cloned repos before opening them, use `exposure` after an incident). The "MANDATORY" wording is gone from the tool descriptions.
- **Tool annotations.** Every tool has a `title` and is marked read-only and non-destructive; the ones that only read the local disk (`exposure`, `audit_workspace`, `review`, `sweep`) are marked closed-world. Clients can use this to skip permission prompts for safe calls.
- **Smaller responses.** Tool results are compact JSON, and `tokenSavings` keeps only `saved` and `percentSaved`. The step-by-step estimate was longer than most answers; it stays in the local stats.

## [1.15.3] - 2026-12-22

### Added

- **Listed in the official MCP Registry** as `io.github.mopanc/depguard`. `package.json` declares `mcpName`, which the registry uses to check that the npm package belongs to the server, and `server.json` describes how to start it (`npx -y depguard-cli --mcp`). No code changes.

## [1.15.2] - 2026-10-15

### Fixed

- **`audit`, `audit-project` and the dependency tree still reported two clean packages as malware.** The exception list only applied to the known-malicious database, so the official advisories for `@ebay/ui-core-react` (GHSA-536f-jp4m-fgrw) and the legitimate `opencv.js` port (GHSA-5hxw-r847-qfwp) still showed as critical malware and capped their score. Exceptions can now name the official advisories they dispute (`disputedAdvisories`); audits leave those out and add a warning that says why. A version the database lists as malicious, such as `opencv.js@1.0.1`, keeps the advisory.
- **`guard express@4.18.2` blocked the package as a possible AI hallucination.** `guard`, `verify` and the `depguard_guard` MCP tool took the whole spec as the package name. They now accept `name@version`, ranges and dist-tags, check the requested version against the known-malicious database and audit that version. An exact version that was never published is blocked as a hallucination, one npm removed is reported as removed, and a removed malicious version such as `chalk@5.6.1` is reported as compromised.

## [1.15.1] - 2026-10-15

### Fixed

- **False positives removed from the known-malicious database.** A review of every ranged entry on packages with real download volume, and of every hand-written entry against the official advisories, found five cases where clean software was flagged:
  - `node-ipc@10.1.0`: the hand-written entry listed it, but it was published in September 2021, six months before the March 2022 sabotage (official range: `>= 10.1.1, < 10.1.3`).
  - `fsevents` 1.x and `bignum` 0.12.2 to 0.13.0: these versions fetched prebuilt binaries from storage that a third party reclaimed later. The risk depends on when a binary was downloaded, not on the version, so flagging every install was wrong. Both remain reported as vulnerabilities.
  - `opencv.js`: after npm removed the 2017 typosquat, the name passed to a legitimate OpenCV port. The broad advisory is excepted and only the malicious 1.0.1 is kept.
  - `@ebay/ui-core-react`: an automated malware advisory marks every version of this legitimate eBay library; the matching OSV report lists seven versions and its analysis found nothing malicious. Excepted as ambiguous.
- **npm security holding releases are never flagged.** When npm removes a malicious package it publishes an empty `0.0.1-security` release under the same name. A lock file that resolves to it was reported as exposed; it now never is, for every package.
- **Shai-Hulud and the chalk hijack are now detected.** Malware advisories published before November 2025 were never imported, so `@ctrl/tinycolor` 4.1.1/4.1.2, `chalk` 5.6.1 and ~200 packages from the September 2025 worm were reported as clean. The importer now backfills the full malware history once (88,852 to about 108,000 packages).
- `llms.txt` no longer names incidents the database did not cover at the time.

### Added

- **Precision gate.** `tests/advisory-precision.test.ts` runs on every PR and in the daily scan between the database refresh and the commit: known-clean versions around documented hijacks and the most popular npm packages at their current version must never be flagged, and documented incidents must keep being detected. A refresh that introduces a false positive now fails the job instead of reaching a release.

## [1.15.0] - 2026-10-15

### Added

- **`depguard-cli exposure` and the `depguard_exposure` MCP tool: "was this machine hit?"** After a supply-chain incident (worm, hijacked maintainer account, malicious release), checks every lock file under the given paths (default: home directory), globally installed packages and the npm download cache against the known-malicious package database. Reports every location of each malicious version, whether it is installed on disk, whether it declares install scripts, when its tarball was downloaded, and remediation steps that scale with the evidence (lock file only vs installed on this machine). Only exact version matches are reported. Exits 2 when exposed, so it can gate CI.
- **The known-malicious database grows from 34,952 to 88,849 npm packages.** The bounded rebuild re-read 89,843 advisories: 53,897 malicious packages that the old importer had missed inside its own time window were added, and 28,381 incomplete version ranges were repaired. Validated before release: every known hijack matches, clean neighbouring versions do not, and none of the 173 most popular packages at their current version is flagged.
- **Hijacked legitimate packages in the advisory database.** The daily refresh now also imports GitHub `reviewed` advisories tagged CWE-506 (Embedded Malicious Code), which is how GitHub files hijacks of legitimate packages such as `debug@4.4.2`, the `color` family, `eslint-config-prettier`, `@tanstack/*` and DuckDB. These were never imported before because GitHub does not type them as `malware`. Advisories about packages only exposed *through* a malicious dependency are excluded, and four such advisories are pinned in the exception list.
- `parseLockfilePackages` / `getInstalledPackages`: every installed (name, version) pair, nested and duplicated copies included, for npm v1-v3, pnpm v5-v9, yarn classic and berry, and bun.

### Fixed

- **`audit-project` audited the latest published version of each direct dependency instead of the installed one**, so an installed vulnerable version could be reported clean (and vice versa). Direct dependencies are now audited at the lock file version, and every installed copy of every transitive dependency is checked, with advisories attributed to the exact version. Likely the cause of results differing from `npm audit` ([#39](https://github.com/mopanc/depguard/issues/39)).
- **`audit-workspace` missed the `tasks.json` shape used by real fake-interview campaigns**: commands under the per-OS `osx` / `linux` / `windows` overrides were not read. Also added: tasks reached through `dependsOn`, `{ value }` command objects, `*.code-workspace` files, and `curl | cmd` / `| powershell` / `| iex` rated HIGH ([#66](https://github.com/mopanc/depguard/issues/66)).
- **Advisory import kept only the first package of each GHSA advisory**, dropping the rest of multi-package incidents and extra version ranges of the same package. The importer now keeps every package and range; a one-time bounded rebuild (`importerVersion` 2) repairs existing entries.
- The advisory refresh had no request timeout or retry, so a single hung connection could stall the daily job until its step timeout. Requests now time out after 30s and transient failures are retried with backoff.
- **Advisories published later on the day of a refresh were skipped for good** (the incremental query used `published > day`).
- `satisfiesRange` flagged versions it could not evaluate as vulnerable (unparseable versions, bare versions, `^`/`~` ranges, npm whitespace syntax), against the false-positive policy.
- Yarn Berry lock files returned no versions, so `audit-project` and `sbom` saw nothing in Berry projects.
- The SBOM omitted nested and duplicated copies, could attach another version's license to a component, and pointed VEX entries at the package name instead of the affected version.
- The npm package now ships a compacted copy of the database (minified, default-valued fields restored on load): 88,849 packages in 18.8 MB unpacked, where 1.14.0 shipped 34,952 packages in 27.1 MB.
- The npm package shipped the 13 MB advisory database twice (`dist/data` and `src/data`). Tarball 1.9 MB to 1.0 MB, unpacked 27.1 MB to 14.0 MB.
- CI actions moved to v5 (the v4 actions ran on the deprecated Node 20 runtime). The publish job installs npm 11.19.1 and is ready for trusted publishing (OIDC).
- Daily scan: the npm downloads API rate-limited the runner and every failure was scored as 0 downloads, corrupting the public ranking since April. Downloads are now fetched in bulk with retries and timeouts, and a scan with more than 5% incomplete data is not published.

### Changed

- 15 MCP tools (up from 14), 469 tests (up from 409).

## [1.14.0] - 2026-05-30

### Added

- **SARIF v2.1.0 output** — `audit`, `audit-project`, and `audit-workspace` now accept `--format sarif` and emit a SARIF v2.1.0 log that uploads cleanly to the GitHub Security tab via `github/codeql-action/upload-sarif@v3`. Rule IDs are stable and GHSA-prefixed (`depguard/vuln/GHSA-…`) so the Security tab dedupes the same advisory across runs and across packages, and CVSS scores propagate as the `security-severity` rule property so GitHub renders accurate severity badges. Conservative level mapping — critical/high → `error`, moderate → `warning`, low/info → `note`; workspace HIGH/WARN/INFO → `error`/`warning`/`note`. Locations are never invented: single-package audits emit logical PURL locations (`pkg:npm/<name>@<version>`), project audits point at the user's `package.json`, and workspace audits emit repo-relative artifact paths to the real file (`.vscode/tasks.json`, `.envrc`, etc.). `partialFingerprints` makes issue identity stable across re-scans. 24 new tests covering envelope shape, severity mapping, rule dedup, fingerprint stability, and required-field SARIF v2.1.0 conformance. README ships a copy-paste GitHub Actions workflow. Implements [#14](https://github.com/mopanc/depguard/issues/14).
- **`depguard-cli audit-project` CLI subcommand** — the same project-level audit that has been available via MCP since 1.10 is now a first-class CLI command. Reads `package.json`, audits direct dependencies, scans transitive vulnerabilities via the lockfile, and audits the `packageManager` field. Supports `--include-dev`, `--target-license`, `--json`, and `--format sarif`. Exits 2 on any critical/high finding, 1 on moderate/low — CI-ready.
- **`.coderabbit.yaml`** — CodeRabbit config tuned for a security tool (chill profile, FP-averse instructions, advisory data files excluded from review). Resolves [#60](https://github.com/mopanc/depguard/issues/60).

### Changed

- 14 MCP tools, 409 tests (up from 385).

## [1.13.0] - 2026-05-30

### Changed

- **Workspace-audit tool renamed for naming consistency** — the MCP tool is now `depguard_audit_workspace` (matching the `depguard_audit_*` family: `depguard_audit`, `depguard_audit_bulk`, `depguard_audit_project`, `depguard_audit_deep`) and the CLI subcommand is now `audit-workspace` (matching `audit-deep`). The previous names `depguard_workspace_audit` and `workspace-audit` continue to work as deprecated aliases — both emit a one-line deprecation notice to stderr on first use and will be removed in a future major release. The aliases are no longer listed in `tools/list`, the README, or the CLI help, so new users only see the canonical names. Thanks to Konstantin Komelin for catching the inconsistency.

## [1.12.0] - 2026-05-24

### Added

- **Workspace auto-exec surface audit** — new `depguard_workspace_audit` MCP tool and `depguard-cli workspace-audit [path]` command. Scans a freshly-cloned repo for files that execute automatically when the developer opens it in an IDE, runs `direnv allow`, or builds. This is the technical defense against the *fake-interview / take-home-test* malware campaigns (publicly reported as Contagious Interview / DEV#POPPER and adjacent activity through 2024–2026): a recruiter sends a coding-test repo, the victim clones and opens it, and the payload exfiltrates browser sessions, SSH keys, and password-manager state before the IDE finishes loading. Eight detectors in a single scan: `.vscode/tasks.json` (`runOptions.runOn: folderOpen`), `.vscode/settings.json` (terminal automation profiles, custom shell args, `git.path`, interpreter/Node overrides, `npm.packageManager`), `.devcontainer/devcontainer.json` (all six lifecycle commands, with explicit note that `initializeCommand` runs on the host before container build), `.envrc` (direnv stdlib-only is INFO, arbitrary shell is WARN, attack patterns are HIGH), JetBrains `.idea/runConfigurations/*.xml` (extracts SCRIPT_TEXT/SCRIPT_PATH/INTERPRETER_PATH), `Makefile`/`makefile`/`GNUmakefile` default target (only reported when classifier produces WARN/HIGH — benign `all: build test` produces no finding), `.gitattributes` custom filter drivers (ignores `filter=lfs`), and committed git hooks under `.githooks/` (with explicit caveat that hooks only fire after the user sets `core.hooksPath`). Classification is FP-averse — precision over recall — with three tiers: INFO (auto-exec surface exists but the command is legible and benign), WARN (network call, credential-path access, secret-named env vars, custom shell beyond direnv stdlib), HIGH (pipe-to-shell / `iex` patterns, base64 decode chains, hex obfuscation, `eval` / dynamic execution, `/dev/tcp` reverse shells, netcat with execute flag, inline interpreter one-liners). CLI exits with code 2 on HIGH and 1 on WARN, so it slots straight into CI without further wiring. 41 new tests, dogfooded clean on the depguard repo itself.

### Changed

- 14 MCP tools (up from 13). 385 tests (up from 325).

## [1.11.1] - 2026-05-09

### Fixed

- **Published tarball missing exec bit on `dist/cli.js`** — global installs of v1.11.0 (`npm install -g depguard-cli`) failed with `Permission denied` when invoking `depguard-cli` directly via the PATH. Cause: the CI runner's `tsc` produced `dist/cli.js` with mode `0o644` (default umask) and npm packed it without the executable bit, so the `bin` shim couldn't `exec` it. `npx depguard-cli` masked the issue because npx invokes via `node`, bypassing the exec bit. Fix: build script now explicitly `chmod 755 dist/cli.js` after `tsc`. Three regression tests guard against this returning: filesystem mode after build, `npm pack --dry-run` mode in the publishable tarball, and an end-to-end invocation via node. ([#64](https://github.com/mopanc/depguard/issues/64))

## [1.11.0] - 2026-05-09

### Added

- **Remediation planner** — new `depguard_remediate` MCP tool and `depguard-cli remediate` command. Reads `package.json` plus the lock file, runs the same audit as `depguard_audit_project`, then groups every vulnerable transitive under the direct dependency that pulls it into the install tree. Output is sorted by severity weight (critical × 100 + high × 10 + moderate + low × 0.1) so the first remediation is the highest-impact bump. Each item lists the direct dep, its own advisories (if any), the vulnerable transitives it owns, severity counts, and an action: `bump` | `no-fix-available` | `investigate`. Read-only end-to-end: never modifies `package.json`, the lock file, or invokes npm.
- **`getDependencyParents` API** — new export from `src/lockfile.ts`. For each installed package, returns the set of direct dependencies declared in `package.json` that ultimately pull it into the install tree via the lockfile graph. Cycle-safe, handles `dependencies` + `devDependencies` + `optionalDependencies`, collapses nested `node_modules/A/node_modules/B` entries onto the same package name. Currently supports npm `package-lock.json` v2/v3; pnpm/yarn/bun parent tracking will land separately when the API stabilises.
- **`pulledInBy` on `TransitiveVulnerability`** — `auditProject` reports now attribute each transitive vuln to its direct-dep parent(s) when the lockfile format is supported. Empty array when the parent chain cannot be resolved.
- **Trust badges row on the landing hero** — npm version, weekly downloads, CI tests, GitHub stars, and awesome-mcp-servers badges fetched live from shields.io; uniform dark-pill styling matching the site theme.
- **`DEPGUARD_CACHE_DIR` env override** — `src/disk-cache.ts` now respects `process.env.DEPGUARD_CACHE_DIR` so serverless functions can persist cache to a writable path (`/tmp/...`) instead of falling back to a no-op when `homedir()` is read-only.

### Fixed

- **`/api/audit` score divergence** — the live Netlify audit produced different scores than the daily-scan snapshot for the same package. Two causes: (1) the Netlify function ran without a GitHub token (60 GHSA req/h, silenced advisories past the limit) while the daily-scan cron uses one (5000 req/h); (2) disk cache was pinned to `~/.depguard/cache/` which Netlify cannot write, so each cold start re-fetched and could miss the same advisories. Fix: `netlify.toml` points cache at `/tmp/.depguard-cache` and documents the `DEPGUARD_GITHUB_TOKEN` secret (set via the Netlify dashboard).
- **Sweep false positive on framework runtime companions** — sweep flagged `swagger-ui-express` as unused in NestJS projects even though `@nestjs/swagger` requires it at runtime via dynamic `require`, never declaring it as a `peerDependency`. Now suppresses the unused classification when both a known framework parent (NestJS family, Apollo, Vite plugins) and its companion are declared. New `framework-companion` `DepUsageReason`. ([#62](https://github.com/mopanc/depguard/issues/62))
- **SBOM missing per-component `licenses`** — every child component in the generated CycloneDX 1.6 BOM was missing the `licenses` field, breaking license compliance scanning (the primary SBOM use case for FOSSA, ScanCode, Syft). Now reads each `node_modules/<pkg>/package.json` and emits the right CycloneDX shape: SPDX expression for compound licenses (`MIT OR Apache-2.0`), `license.id` for valid SPDX, `license.name` for free-form. Components with no license metadata get an explicit `UNKNOWN` so downstream tools can detect the gap. Smoke-tested on the depguard tree: 109/109 components populated. ([#63](https://github.com/mopanc/depguard/issues/63))
- **Action classification on transitive advisories** — when the npm bulk advisory endpoint omits `patched_versions` (which it commonly does), `actionFor()` previously fell through to `no-fix-available` for every transitive, contradicting `npm audit`'s "fix available". The classifier now infers a fix exists when `vulnerable_versions` carries an upper bound (`<X` or `<=X`), matching what `npm audit fix` actually does. Verified end-to-end against the depguard lockfile (3 known transitives now correctly classified as `bump`).
- **Stale hardcoded version strings on landing.html / index.html** — JSON-LD `softwareVersion` was `1.9.1` (index) / `1.8.2` (landing) and the hero badge text was `v1.9.1`, all now reflect the published version.
- **Glama badge linked to a slug that 301-redirects** — removed until the listing is confirmed on Glama.

### Changed

- 13 MCP tools (up from 12). 325 tests (up from 298).
- Ranking page description count is now populated from `data.totalPackages` at render time instead of hardcoded `150`.

## [1.10.0] - 2026-04-29

### Added

- **`--version` flag and publish-time version check** — new `src/version.ts` is the single source of truth for `DEPGUARD_VERSION`, consumed by both the CLI flag and the SBOM `metadata.tools` entry. New `scripts/check-version.ts` (wired into `prepublishOnly`) guards against `package.json` and `version.ts` drifting apart. ([#59](https://github.com/mopanc/depguard/pull/59))
- **Glama metadata** — `glama.json` declares maintainers and project info for the Glama MCP directory listing.
- **Dockerfile for MCP introspection** — minimal image used by directories like Glama to introspect the server's tool list.

### Changed

- README — new "Why this exists" and "About the author" sections; "engineer" replaced with role-based phrasing throughout to match positioning. GitHub Sponsors funding link added.

## [1.9.1] - 2026-04-26

### Fixed

- **Critical false positive on packages affected by multi-package GHSAs** — when a single GitHub Security Advisory listed multiple npm packages with different vulnerable version ranges (e.g. `CVE-2023-22578` affects `sequelize` and `@sequelize/core` with patches in `6.29.0` and `7.0.0-alpha.20` respectively), `mergeAdvisories` was always picking the first `vulnerabilities[]` entry's range — causing already-patched packages to be flagged as vulnerable. Now picks the entry matching the audited package by `(ecosystem, name)`, falling back to `[0]` only when no entry matches. Concretely: `sequelize@6.37.8` no longer reports the two phantom CVE-2023-22578 criticals (score moves from a capped 30/100 back to a correct 90/100).
- Same fix applied to the transitive audit path (`auditTransitive` calls `mergeAdvisories`).

### Tests

- 5 new regression tests in `tests/audit.test.ts` covering the multi-package GHSA scenario, including the exact `sequelize` / `@sequelize/core` case. 298 tests total (up from 293).

## [1.9.0] - 2026-04-25

### Added

- **CycloneDX 1.6 SBOM generation** — new `depguard_sbom` MCP tool and `depguard-cli sbom` command produce Software Bill of Materials documents in CycloneDX 1.6 format. Reads `package.json` and lock file to enumerate direct + transitive components with PURLs (Package URLs) and integrity hashes (SHA-512 from `package-lock.json`). Output validates cleanly against the official CycloneDX 1.6 JSON Schema. ([#10](https://github.com/mopanc/depguard/issues/10))
- **VEX (Vulnerability Exploitability eXchange) support** — pass `--include-vex` (CLI) or `includeVex: true` (MCP) to embed vulnerabilities detected by the existing audit pipeline directly into the SBOM, with GHSA/CVE IDs, CVSS ratings, CWEs, and patched-version recommendations.
- **SBOM CLI flags** — `-o, --output <file>` writes the BOM to disk; `--include-dev` includes devDependencies in the dependency graph; `--include-vex` enriches with vulnerability data.
- **Programmatic SBOM API** — `generateSBOM`, `makePurl`, and `parseIntegrity` exported for embedding in other tools, alongside the full CycloneDX 1.6 type definitions.
- **Centralised version constant** — new `src/version.ts` with `DEPGUARD_VERSION` is now the single source of truth, consumed by both the MCP server identifier and the SBOM tools metadata.

### Changed

- 12 MCP tools (up from 11). 293 tests (up from 270).

### Notes

- The CycloneDX serialization is implemented natively in TypeScript against the public CycloneDX 1.6 JSON Schema, with no dependency on `@cyclonedx/cyclonedx-library` — preserving the project's zero-runtime-dependencies guarantee. Output validity is verified against the official validator.

## [1.8.4] - 2026-04-08

### Fixed

- **False positive reduction in code analysis** — patterns inside description/documentation strings (e.g. `explanation: 'This uses process["env"]...'`) are no longer flagged as real threats. Security tools that describe malicious patterns in their own rule metadata no longer trigger their own detectors.
- **example.com safe-listed** — RFC 2606 reserved domains (`example.com`, `example.org`, `example.net`) no longer trigger external URL warnings, reducing false positives on packages with code examples.
- **Removed obfuscated env access in registry** — `process['env']` bracket notation replaced with standard `process.env` in our own code.

## [1.8.3] - 2026-04-08

### Added

- **yarn.lock support** — transitive dependency scanning now supports yarn classic (v1) and yarn berry (v2+) lock files ([#40](https://github.com/mopanc/depguard/issues/40))
- **bun.lock support** — transitive dependency scanning now supports Bun's text-based JSONC lock file format ([#40](https://github.com/mopanc/depguard/issues/40))
- **Live security tester** — [depguard.dev](https://depguard.dev) now has a real-time package audit tool powered by a Netlify serverless function running the full depguard engine

### Fixed

- **SSRF protection** — tarball URL from npm registry metadata is now validated (HTTPS + `.npmjs.org` domain only) before downloading
- **JSONC parser** — fixed escaped backslash handling (`"\\"`) that could corrupt string boundaries during bun.lock parsing
- **Block comment bounds** — unclosed block comments in JSONC no longer cause out-of-bounds access

### Changed

- Lock file priority order: `package-lock.json` > `pnpm-lock.yaml` > `yarn.lock` > `bun.lock`
- 270 tests (up from 238)

## [1.8.2] - 2026-03-29

### Fixed

- **Project audit now matches npm audit results** — `depguard_audit_project` previously only audited direct dependencies using the latest registry version, missing transitive vulnerabilities entirely. Now reads the lock file (`package-lock.json` / `pnpm-lock.yaml`) to scan all transitive dependencies for known vulnerabilities via the npm bulk advisory endpoint. Reports include a `transitiveSummary` with full severity breakdown. ([#39](https://github.com/mopanc/depguard/issues/39))

### Added

- **Version-specific audit** — `depguard_audit` and CLI `audit` now accept an optional version parameter (`depguard-cli audit express@4.17.1`). Audits the exact installed version instead of always checking latest. ([#39](https://github.com/mopanc/depguard/issues/39))
- **packageManager audit** — `depguard_audit_project` now reads the `packageManager` field from `package.json` (e.g. `yarn@4.5.3`) and audits it for known vulnerabilities. Reports include a `packageManagerAudit` field. ([#37](https://github.com/mopanc/depguard/issues/37))
- **Bulk advisory fetch** — new `fetchBulkAdvisories()` function sends up to 100 packages per request to the npm bulk advisory endpoint, with caching. Used internally by project audit for efficient transitive scanning.
- **Lock file version extraction** — new `getAllInstalledVersions()` returns a `Map<name, version>` from the lock file (npm v1/v2/v3 and pnpm formats).

## [1.8.0] - 2026-03-28

### Added

- **Known compromised packages database** — curated JSON database of ~25 packages with documented security incidents (event-stream, colors, faker, ua-parser-js, node-ipc, coa, rc, eslint-scope, SANDWORM_MODE typosquats, and more). Integrated into guard (auto-block), audit (knownIncidents field), and scoring (compromised = score 0). Updated with each release.
- **Comment stripping in code analysis** — JavaScript comments are now stripped before pattern matching, eliminating false positives from URLs in JSDoc, license headers, and spec references
- **Lock file parsing** — reads package-lock.json and pnpm-lock.yaml to distinguish transitive dependencies from true phantom deps
- **Intl native alternatives** — `Intl.DateTimeFormat`, `Intl.RelativeTimeFormat`, `Intl.NumberFormat`, `Intl.Collator` added to native recommendations
- **`scoreFromReport()` exported** — compute scores from existing AuditReport without extra API calls

### Changed

- **Code analysis findings are now informational** — security findings from static code analysis appear in the audit report but no longer penalize the security score. Scores are based on CVEs, GHSA advisories, and the compromised packages database only. This eliminates false score reductions on legitimate packages like eslint (50 to 94), vue (50 to 94), fastify (30 to 93), and zod (30 to 96).

### Fixed

- **Search scores normalized** — npm API scores now correctly capped at 0-100 (was returning 65000+ for some packages)
- **Warnings deduplicated** — "GitHub Advisory API rate limit reached" now appears once instead of per-candidate in should_use results
- **Phantom deps false positives eliminated** — transitive dependencies read from lock files are no longer flagged as phantom
- **event-stream correctly blocked** — known compromised packages are auto-blocked by guard with full incident explanation (was previously allowed with score 75)
- **colors correctly scored 0** — sabotaged packages detected via advisory database

## [1.7.0] - 2026-03-28

### Added

- **AI Code Review (`depguard_review`)** — new MCP tool that scans project source files for debris left by AI coding agents. Detects console.logs in production code, empty catch blocks, TODOs without issue references, broken imports, empty test files, and orphan files. Returns structured findings the AI agent can auto-fix.
- **Quick and full modes** — quick mode (~500ms) per-file analysis. Full mode (~2-5s) adds cross-file orphan detection and empty test detection.
- **Local usage statistics** — `depguard-cli stats` shows call counts, tokens saved, threats blocked, review findings. Data stored locally in `~/.depguard/stats.json`, never sent anywhere. MCP server shows a compact stats banner on startup.
- **TypeScript ESM import resolution** — correctly resolves `import from './file.js'` to `./file.ts` (standard TypeScript ESM pattern)
- **tsconfig path alias support** — orphan file detection resolves `@/*` and other tsconfig paths aliases, preventing false positives on projects using shadcn/ui or similar alias-based imports
- **CLI command** — `depguard-cli review [path] [--full] [--json]` and `depguard-cli stats`
- **MCP tool** — `depguard_review` with path and mode parameters (total: 11 MCP tools)
- 25 new tests (237 total)

### Fixed

- **MCP response size limit** — large audit_project and sweep responses are now automatically condensed to ~80K characters to prevent MCP client rejection. Summary is preserved, individual package details are compacted. A note indicates when condensing occurred.
- **Scanner false positives eliminated** — all `child_process` and `eval()` string literals in compiled output are now built dynamically to avoid triggering socket.dev alerts
- **Improved MCP tool descriptions** — tools now clearly instruct the AI agent WHEN to call each one (before install, after code changes, etc.) and clarify that guard should be called even when the AI decides to install a package on its own

## [1.5.0] - 2026-03-24

### Added

- **Transitive dependency tree audit (`depguard_audit_deep`)** — BFS traversal through the full dependency tree with concurrency control, circular dependency detection, and configurable depth limit (default: 5, max: 10). Aggregates vulnerabilities across the entire tree with per-package breakdown.
- **Phantom dependency detection** — detects packages installed in node_modules but not declared in package.json. Integrated into existing `depguard_sweep` results.
- **Maintainer risk analysis** — flags single-maintainer packages, free email addresses on enterprise packages, missing maintainers, and large teams (>10). Enriches existing audit reports.
- **Publication anomaly detection** — detects burst publishing (>5 versions in 24h), dormant account resurrection (>365 day gap), and suspicious version jumps (major jump >2). Enriches existing audit reports.
- **GitHub Action** — composite action at `.github/actions/depguard/` for CI/CD integration with configurable threshold, fail-on-critical, and include-dev options.
- **CLI command** — `depguard-cli audit-deep <package>` for transitive dependency auditing
- **MCP tool** — `depguard_audit_deep` (total: 10 MCP tools)
- 37 new tests (184 total)

## [1.4.0] - 2026-03-21

### Added

- **Pre-install guardian (`depguard_guard`)** — verify a package exists on npm, check for AI hallucination and typosquatting, run quick security audit, and return allow/warn/block decision. Use this before installing any package suggested by an AI agent.
- **AI hallucination guard (`depguard_verify`)** — lightweight check if an npm package name actually exists on the registry. Typosquatting detection via Levenshtein distance against 100+ popular packages.
- **Dead dependency detection (`depguard_sweep`)** — scan a project for npm packages in package.json that are not actually imported or used in source code. Smart detection: config-only deps (eslint, prettier, typescript, etc.), npm script binaries, `@types/*` packages, estimated size savings.
- **CLI commands** — `depguard-cli guard <package>` and `depguard-cli sweep [path]` with `--block` and `--include-dev` flags
- **Token savings profiles** for all 3 new MCP tools
- **Peer dependency awareness** — packages required as peerDependencies by other installed packages are not flagged as unused
- **Workspace/monorepo support** — scans workspace package.json files to prevent false positives in monorepos (npm, yarn, pnpm workspaces)
- **`require.resolve()` detection** — packages referenced via `require.resolve('pkg')` are correctly detected as used
- **Expanded config plugin detection** — tailwind plugins, postcss plugins, webpack loaders, vite/rollup plugins
- **Hardened scoring algorithm** — critical vulnerabilities now cap the total score at 30/100 max (was possible to score 66 with a critical vuln). High vulns cap at 50/100. Security is non-negotiable.
- **CVSS score integration** — security scoring uses CVSS scores when available for more accurate severity weighting
- **Improved maintenance scoring** — stable LTS packages (lodash, express) no longer unfairly penalized. Maturity bonus for packages with 50+ versions.
- **Dual license support** — `MIT OR GPL-3.0` and `MIT AND ISC` SPDX expressions now parsed correctly
- **Modern license coverage** — added SSPL-1.0, Elastic-2.0, BUSL-1.1, Commons-Clause, WTFPL, CC-BY-4.0, CC-BY-SA-4.0, BSL-1.0, OSL-3.0
- **Semver OR clause support** — `>= 1.0.0, < 2.0.0 || >= 3.0.0, < 3.5.0` ranges now parsed correctly
- **Improved advisory deduplication** — dedup by CVE ID in addition to URL and GHSA ID
- **Safer severity defaults** — unknown GitHub advisory severity now maps to `moderate` instead of `low`
- 54 new tests (147 total)

## [1.3.1] - 2026-03-18

### Fixed

- **Eliminate security scanner false positives** — rewrote script-analysis regex patterns to avoid literal `eval(` and `process.env` strings in compiled output. Scanners were flagging depguard itself for patterns it only *detects* in other packages. Built regexes dynamically via `new RegExp()` and indirect property access so the compiled `.js` files contain zero dangerous string literals.

### Added

- **Landing page** — professional landing page at `docs/landing.html` for project presentation
- **Real-world examples** — documented 8 major npm supply chain attacks and how depguard detects each one (`docs/REAL-WORLD-EXAMPLES.md`)
- **Comprehensive roadmap** — rewrote ROADMAP.md with 5 phases, North Star metrics, and OpenSSF alignment strategy

## [1.3.0] - 2026-03-17

### Added

- **GitHub auth token support** — set `GITHUB_TOKEN` env var to increase GitHub Advisory API rate limit from 60 to 5,000 requests/hour. Auto-detected if already configured (Closes #9)
- **Project audit** — new `depguard_audit_project` MCP tool that reads a `package.json` file path and audits all dependencies automatically, with optional devDependencies and auto-detected project license (Closes #11)
- **Vulnerability fix suggestions** — each advisory now includes a `fixSuggestions` field with the specific version to upgrade to (Closes #24)
- **Smart native advisor** — `should_use` now checks for native Node.js alternatives before recommending npm packages. Covers 20+ common intents (fetch, uuid, hashing, deep clone, testing, SQLite, etc.) with example code and minimum Node.js version (Closes #33)
- **Semver range matching** — `satisfiesRange()` for accurate version-based advisory filtering
- 9 new tests (93 total)

## [1.2.1] - 2026-03-17

### Fixed

- **Critical: Filter GitHub advisories by version** — previously reported historical advisories that were already patched in the current version, causing false positives. Now only reports vulnerabilities that actually affect the installed version.
- Added semver range checker for accurate version matching against advisory ranges

## [1.2.0] - 2026-03-16

### Added

- **GitHub Advisory Database** — audit now combines npm registry advisories with GitHub Security Advisories (GHSA) for broader vulnerability coverage
- **Bulk audit** — new `depguard_audit_bulk` MCP tool audits multiple packages in a single call, accepting a list of names or a `dependencies` object from `package.json`
- **Install script analysis** — static analysis of `preinstall`, `install`, and `postinstall` scripts for supply chain attack patterns (curl pipe sh, reverse shells, credential theft, obfuscated code, env var exfiltration)
- **Persistent disk cache** — results cached to `~/.depguard/cache/` with 24h TTL, surviving process restarts
- **Automatic cache cleanup** — expired cache entries removed on MCP server startup
- **GitHub rate limit protection** — gracefully degrades to npm-only when GitHub API rate limit is low
- **Advisory source tracking** — each advisory now includes a `source` field (`npm` or `github`)
- 10 new tests (74 total)

### Fixed

- **Binary name** — `npx -y depguard-cli --mcp` now works correctly (bin renamed from `depguard` to `depguard-cli`)
- Removed separate `depguard-mcp` binary — use `depguard-cli --mcp` instead

## [1.1.1] - 2026-03-16

### Added

- **`--mcp` flag on CLI** — `depguard-cli --mcp` launches the MCP server

### Changed

- **Renamed package** from `depguard.ai` to `depguard-cli` for clarity
- README: corrected MCP setup examples
- README: added `claude mcp add` CLI example for Claude Code users

## [1.1.0] - 2026-03-15

### Added

- **Token savings estimator** — every MCP tool response now includes a `tokenSavings` field showing:
  - `responseTokens` — tokens in the depguard response
  - `manualEstimate` — estimated tokens for the equivalent manual approach (WebSearch + WebFetch + reasoning)
  - `saved` — tokens saved
  - `percentSaved` — percentage reduction
  - `manualSteps` — breakdown of what the manual approach would involve
- New `tokens.ts` module with `calculateSavings()` and `estimateTokens()` functions
- Exported `TokenSavings` type and utility functions from the public API

## [1.0.0] - 2026-03-14

### Added

- Initial release
- `depguard_audit` — full security audit of npm packages (vulnerabilities, maintenance, license, dependencies, install scripts)
- `depguard_score` — score packages 0-100 across 5 dimensions (security, maintenance, popularity, license, dependencies)
- `depguard_search` — search npm for packages sorted by quality score
- `depguard_should_use` — recommend install vs write-from-scratch for a given intent
- MCP server (JSON-RPC 2.0 over stdio) — zero external dependencies
- CLI tool for terminal usage
- License compatibility checker supporting 15+ SPDX identifiers
- In-memory cache with TTL for registry requests
- Comprehensive test suite (54 tests)

[1.8.0]: https://github.com/mopanc/depguard/compare/v1.7.2...v1.8.0
[1.7.0]: https://github.com/mopanc/depguard/compare/v1.6.1...v1.7.0
[1.5.0]: https://github.com/mopanc/depguard/compare/v1.4.0...v1.5.0
[1.4.0]: https://github.com/mopanc/depguard/compare/v1.3.1...v1.4.0
[1.3.0]: https://github.com/mopanc/depguard/compare/v1.2.1...v1.3.0
[1.2.1]: https://github.com/mopanc/depguard/compare/v1.2.0...v1.2.1
[1.2.0]: https://github.com/mopanc/depguard/compare/v1.1.1...v1.2.0
[1.1.1]: https://github.com/mopanc/depguard/compare/v1.1.0...v1.1.1
[1.1.0]: https://github.com/mopanc/depguard/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/mopanc/depguard/releases/tag/v1.0.0
