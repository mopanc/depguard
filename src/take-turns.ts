/**
 * When several agents need the same thing at the same moment, one gets it and the others wait
 * for its copy on disk.
 *
 * Waiting is only ever a saving. Whatever goes wrong with the turn (a dead process, a folder that
 * cannot be written, a slow network), the agent stops waiting and does the work itself.
 */
import { closeSync, fstatSync, mkdirSync, openSync, readFileSync, unlinkSync, writeFileSync } from 'node:fs'
import { dirname } from 'node:path'

const MAX_WAIT_MS = 10_000
const LOOK_EVERY_MS = 40

const running = new Map<string, Promise<unknown>>()

function isHeld(turn: string): boolean {
  let fd: number | undefined
  try {
    fd = openSync(turn, 'r')
    if (Date.now() - fstatSync(fd).mtimeMs > MAX_WAIT_MS) return false
    const pid = Number(readFileSync(fd, 'utf8'))
    // Empty for an instant, between being created and being written
    if (pid) process.kill(pid, 0)
    return true
  } catch (err) {
    // EPERM: it runs, as another user
    return (err as NodeJS.ErrnoException).code === 'EPERM'
  } finally {
    if (fd !== undefined) closeSync(fd)
  }
}

/** True when it is our turn, false when another process has it. Throws when turns cannot be taken here. */
function take(turn: string): boolean {
  for (let tries = 0; ; tries++) {
    try {
      mkdirSync(dirname(turn), { recursive: true })
      writeFileSync(turn, String(process.pid), { flag: 'wx' })
      return true
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'EEXIST') throw err
      if (isHeld(turn)) return false
      if (tries) throw err
      // Left behind by a process that ended
      try { unlinkSync(turn) } catch { /* somebody else did */ }
    }
  }
}

/**
 * `look` reads the copy on disk, and gives undefined when there is none. `work` makes it.
 * `turn` is a file that exists while somebody works on this.
 */
export function takeTurns<T>(turn: string, look: () => T | undefined, work: () => Promise<T>): Promise<T> {
  const started = running.get(turn)
  if (started) return started as Promise<T>
  const result = (async () => {
    let ours = false
    try {
      try {
        ours = take(turn)
        for (const end = Date.now() + MAX_WAIT_MS; !ours && Date.now() < end && isHeld(turn);) await new Promise(r => setTimeout(r, LOOK_EVERY_MS))
        // Also when the turn is ours: it may have been finished just before we took it
        const known = look()
        if (known !== undefined) return known
      } catch { /* no turns here: just work */ }
      return await work()
    } finally {
      if (ours) try { unlinkSync(turn) } catch { /* taken over by another */ }
    }
  })().finally(() => running.delete(turn))
  running.set(turn, result)
  return result
}
