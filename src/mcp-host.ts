/**
 * The MCP server the client starts. It holds no data: it starts a worker (mcp.ts) when a request
 * comes, passes the lines both ways, and lets the worker go after a quiet moment.
 *
 * One server runs per agent session, for hours, and is asked something a few times. Node does not
 * give back the memory a check needed, but the system takes all of it back when a process ends.
 * The next worker finds npm's answers in the disk cache.
 */
import { spawn, type ChildProcess } from 'node:child_process'
import { extname } from 'node:path'
import { fileURLToPath } from 'node:url'
import type { Readable } from 'node:stream'

type Id = string | number
interface Message { id?: Id | null; method?: string; params?: { requestId?: Id } }

const IDLE_MS = Number(process.env.DEPGUARD_MCP_IDLE_MS) || 20_000
/** Id of the `initialize` repeated to a new worker. Its answer is not for the client. */
const REPEATED = 'depguard-worker-start'

let worker: ChildProcess | null = null
let started = false
let toolCalled = false
let initialize: Message | null = null
let idle: NodeJS.Timeout | undefined
const waiting = new Set<Id>()

const reply = (id: Id | null, body: object) => process.stdout.write(`${JSON.stringify({ jsonrpc: '2.0', id, ...body })}\n`)
const send = (line: string) => worker?.stdin?.write(`${line}\n`)

/** Not node:readline, which also cuts at U+2028, a character JSON leaves as it is. */
function onLines(stream: Readable, handle: (line: string) => void): void {
  let rest = ''
  stream.setEncoding('utf8')
  stream.on('data', (chunk: string) => {
    const lines = (rest + chunk).split('\n')
    rest = lines.pop() ?? ''
    for (const line of lines) if (line.trim()) handle(line)
  })
  stream.on('end', () => { if (rest.trim()) handle(rest) })
}

function startWorker(): void {
  const self = fileURLToPath(import.meta.url)
  const child = spawn(
    process.execPath,
    [...process.execArgv, '--max-semi-space-size=1', fileURLToPath(new URL(`./mcp${extname(self)}`, import.meta.url)), ...process.argv.slice(2)],
    {
      stdio: ['pipe', 'pipe', 'inherit'],
      windowsHide: true,
      // glibc keeps freed memory in up to 8 arenas per core; two are enough here. Other systems ignore it
      env: { MALLOC_ARENA_MAX: '2', ...process.env, DEPGUARD_MCP_RESUMED: started ? '1' : '', DEPGUARD_MCP_TIP_GIVEN: toolCalled ? '1' : '' },
    },
  )
  worker = child
  // A worker that ends with questions open must not leave the agent waiting, or thinking all is well
  const ended = () => {
    if (worker !== child) return
    worker = null
    for (const id of waiting) reply(id, { error: { code: -32603, message: 'depguard stopped before it could answer, so nothing was checked. Try again' } })
    waiting.clear()
  }
  child.on('error', ended)
  child.on('close', ended)
  child.stdin.on('error', () => { /* 'close' answers for it */ })
  onLines(child.stdout, line => {
    let id: Id | null | undefined
    try {
      id = (JSON.parse(line) as Message).id
    } catch {
      return
    }
    if (id === REPEATED) return
    process.stdout.write(`${line}\n`)
    if (id !== undefined && id !== null) waiting.delete(id)
    rest()
  })
  if (started && initialize) send(JSON.stringify({ ...initialize, id: REPEATED }))
  started = true
}

/** Let the worker go when nothing was asked for a while. */
function rest(): void {
  clearTimeout(idle)
  if (waiting.size) return
  idle = setTimeout(() => {
    const done = worker
    worker = null
    done?.stdin?.end()
  }, IDLE_MS).unref()
}

onLines(process.stdin, line => {
  let message: Message
  try {
    message = JSON.parse(line) as Message
  } catch {
    reply(null, { error: { code: -32700, message: 'Parse error' } })
    return
  }
  const { id, method } = message
  if (id === undefined || id === null) {
    if (method === 'notifications/cancelled' && message.params?.requestId !== undefined && waiting.delete(message.params.requestId)) {
      send(line)
      rest()
    }
    return
  }
  if (method === 'ping') {
    reply(id, { result: {} })
    return
  }
  clearTimeout(idle)
  if (!worker) startWorker()
  if (method === 'initialize') initialize = message
  if (method === 'tools/call') toolCalled = true
  waiting.add(id)
  send(line)
})
// The worker answers what is still open, and ends; then nothing keeps this process alive
process.stdin.on('end', () => worker?.stdin?.end())
