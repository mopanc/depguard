# depguard plugin for Claude Code

This branch holds only the Claude Code plugin, so adding the marketplace downloads a few hundred KB instead of the whole repository. It is updated at each release; the source is on [main](https://github.com/mopanc/depguard).

```
/plugin install depguard --marketplace mopanc/depguard#plugin
```

Every npm, pnpm, yarn and bun install is checked before Claude Code runs it (known malware is denied, risky packages ask first), and the depguard MCP tools are added. See [depguard.dev](https://depguard.dev).
