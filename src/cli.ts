#!/usr/bin/env node
/**
 * Loads only what the command needs: an MCP server stays open as long as the agent session,
 * and everything it imports stays in memory with it.
 */
const mcp = process.argv.includes('--mcp') && !process.argv.some(a => a === '--version' || a === '-v')
void (mcp ? import('./mcp-host.js') : import('./commands.js'))

export {}
