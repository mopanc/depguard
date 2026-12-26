# Security

## Report a vulnerability

Please report it in private: [open a report on GitHub](https://github.com/mopanc/depguard/security/advisories/new). Do not open a public issue for it.

Say what an attacker could do, which version you used, and how to reproduce it. If a malicious package gets past depguard in a way that others could copy, report it here too.

You will get an answer in the same report. depguard is maintained by one person, so there is no promised response time. Once there is a fix, it is released and the report is published, with credit to you unless you prefer otherwise.

**Something else?** For a clean package flagged by mistake, or a known malicious version that is not recognised, [open an issue](https://github.com/mopanc/depguard/issues). Those can be public.

## Supported versions

Fixes go into the latest release. `npx depguard-cli@latest` always runs it.

## What you can verify

- **No third-party code at runtime.** `dependencies` in `package.json` is empty. The development tools listed there are not part of the package.
- **Where the package was built.** Every release since 1.20.0 is published from this repository by GitHub Actions, without an npm token, and carries a provenance statement. In a project that has depguard installed, `npm audit signatures` checks it.
- **Database updates are signed.** Installed copies check an Ed25519 signature before using an update.

## What has and has not been checked

Every change runs the test suite, the linter and GitHub's CodeQL analysis. depguard has not had an independent security audit.
