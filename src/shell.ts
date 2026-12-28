/**
 * The commands a shell line would run, so the hook can find installs in it.
 *
 * Not a full shell. It knows quotes, line continuations, redirections, heredocs, subshells,
 * $(...), `...`, the words in front of a command (`if`, `sudo`, `timeout 60`) and shells that
 * are given a script (`bash -c '...'`, `bash <<EOF`, `echo '...' | sh`).
 *
 * Text that no shell runs is not a command: a commit message, an echo, a file being written.
 * When it is not clear who gets the text, it counts as commands. So does a shell script
 * being written to a file, which is most likely about to run.
 */

export interface ShellCommand {
  words: string[]
  /** Runs in a container, or later from a script: the current folder says nothing about it. */
  elsewhere?: boolean
  /** A script file it runs, whose text is not in the line. */
  script?: string
  /** The script runs in the same shell: `source env.sh`. */
  sourced?: boolean
  /** The file is started by itself (`./tool`), so it may not be a shell script. */
  direct?: boolean
  /** Variables set for this command only: `X=1 npm install`. */
  env?: string[]
}
/** `enter` and `leave` mark a subshell: a `cd` inside it does not move what comes after. */
export type ShellStep = ShellCommand | 'enter' | 'leave'

interface Raw { words: string[]; text: string[]; writes: string[]; pipedFrom?: Raw; pipesTo?: Raw; nested: ShellStep[] }

const MAX_DEPTH = 8
const SHELLS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'ash', 'fish'])
const BEFORE_COMMAND = new Set(['if', 'then', 'elif', 'else', 'while', 'until', 'do', '!', '{', '}', 'time', 'command', 'builtin', 'exec'])
/** Programs that start the program named in their arguments. */
const LAUNCHERS = new Set(['sudo', 'doas', 'env', 'nohup', 'nice', 'ionice', 'timeout', 'gtimeout', 'stdbuf', 'setsid', 'caffeinate', 'xargs', 'watch', 'unbuffer', 'find'])
const CONTAINERS = new Set(['docker', 'podman', 'kubectl', 'docker-compose'])
const STARTS = new Set([...SHELLS, 'npm', 'pnpm', 'yarn', 'yarnpkg', 'bun', 'npx', 'pnpx', 'bunx', 'corepack', 'eval', 'su'])
/** Programs that take text on standard input and do not run it as shell commands. */
const TEXT_ONLY = new Set(['cat', 'tee', 'echo', 'printf', 'git', 'gh', 'glab', 'grep', 'rg', 'sed', 'awk', 'jq', 'sort', 'wc', 'head', 'tail', 'python', 'python3', 'node', 'ruby', 'perl', 'pbcopy', 'psql', 'mysql', 'sqlite3', 'curl', 'patch', 'claude'])
export const ASSIGNMENT = /^[A-Za-z_]\w*\+?=/
const PASS_ON = new Set(['cat', 'tee', 'echo', 'printf'])

const base = (word: string | undefined): string => (word ?? '').split('/').pop() ?? ''

/** Index of the bracket that closes the one just before `from`, quotes respected. */
function closing(s: string, from: string, start: number): number {
  const to = from === '(' ? ')' : '}'
  let open = 1
  for (let i = start; i < s.length; i++) {
    const c = s[i]
    if (c === '\\') i++
    else if (c === "'") { const end = s.indexOf("'", i + 1); if (end < 0) return s.length; i = end }
    else if (c === '"') { i++; while (i < s.length && s[i] !== '"') i += s[i] === '\\' ? 2 : 1 }
    else if (c === from) open++
    else if (c === to && --open === 0) return i
  }
  return s.length
}

function parse(s: string, depth: number): { steps: Array<Raw | 'enter' | 'leave'>; broken: boolean } {
  const steps: Array<Raw | 'enter' | 'leave'> = []
  const fresh = (): Raw => ({ words: [], text: [], writes: [], nested: [] })
  let cmd = fresh()
  let word = ''
  let has = false
  let quoted = false
  let next: 'word' | 'file' | 'skip' | 'heredoc' | 'heredoc-' | 'text' = 'word'
  let broken = false
  const heredocs: Array<{ cmd: Raw; end: string; tabs: boolean; plain: boolean }> = []

  const run = (inner: string) => { cmd.nested.push('enter', ...commandsAt(inner, depth + 1), 'leave') }
  /** `$(...)`, `${...}` or a backtick at i. Returns where it ends, or i when it is none of them. */
  const substitution = (i: number): number => {
    const brace = s[i] === '$' && s[i + 1] === '{'
    if (s[i] === '$' && (s[i + 1] === '(' || brace)) {
      const end = closing(s, s[i + 1], i + 2)
      if (!brace) run(s.slice(i + 2, end))
      word += '$()'
      return end
    }
    if (s[i] === '`') {
      let end = i + 1
      while (end < s.length && s[end] !== '`') end += s[end] === '\\' ? 2 : 1
      run(s.slice(i + 1, end))
      word += '$()'
      return end
    }
    return i
  }
  const endWord = () => {
    if (has) {
      if (next === 'word') cmd.words.push(word)
      else if (next === 'file') cmd.writes.push(word)
      else if (next === 'text') cmd.text.push(word)
      else if (next !== 'skip') heredocs.push({ cmd, end: word, tabs: next === 'heredoc-', plain: quoted })
      next = 'word'
    }
    word = ''; has = false; quoted = false
  }
  const endCommand = (pipe = false) => {
    endWord()
    const done = cmd
    cmd = fresh()
    if (done.words.length || done.nested.length || done.text.length) steps.push(done)
    if (pipe) { done.pipesTo = cmd; cmd.pipedFrom = done }
  }

  for (let i = 0; i < s.length; i++) {
    const c = s[i]
    if (c === '\\') { if (s[i + 1] !== '\n') { word += s[i + 1] ?? ''; has = true } i++ }
    else if (c === "'") {
      let end = i + 1
      const escapes = word.endsWith('$')
      while (end < s.length && s[end] !== "'") end += escapes && s[end] === '\\' ? 2 : 1
      if (end >= s.length) broken = true
      word = (escapes ? word.slice(0, -1) : word) + s.slice(i + 1, end)
      has = quoted = true
      i = end
    } else if (c === '"') {
      has = quoted = true
      for (i++; i < s.length && s[i] !== '"'; i++) {
        if (s[i] === '\\' && /["\\$`\n]/.test(s[i + 1] ?? '')) { i++; if (s[i] !== '\n') word += s[i]; continue }
        const end = substitution(i)
        if (end === i) word += s[i]
        i = end
      }
      if (i >= s.length) broken = true
    } else if (c === '`' || (c === '$' && /[({]/.test(s[i + 1] ?? ''))) { i = substitution(i); has = true }
    else if ((c === '<' || c === '>') && s[i + 1] === '(') { const end = closing(s, '(', i + 2); run(s.slice(i + 2, end)); word += '$()'; has = true; i = end }
    else if (c === '<' || c === '>' || (c === '&' && s[i + 1] === '>')) {
      if (/^\d+$/.test(word) && !quoted) { word = ''; has = false }
      endWord()
      const op = /^(?:<<<|<<-|<<|<&|<>|<|&>>|&>|>>|>&|>\||>)/.exec(s.slice(i, i + 3))?.[0] ?? c
      next = op === '<<<' ? 'text' : op === '<<-' ? 'heredoc-' : op === '<<' ? 'heredoc' : op.includes('>') && op !== '>&' ? 'file' : 'skip'
      i += op.length - 1
    } else if (c === '#' && !has) { while (i + 1 < s.length && s[i + 1] !== '\n') i++ }
    else if (c === '(' || c === ')') { endCommand(); steps.push(c === '(' ? 'enter' : 'leave') }
    else if (c === '|') { const or = s[i + 1] === '|'; endCommand(!or); if (or || s[i + 1] === '&') i++ }
    else if (c === ';' || c === '&') endCommand()
    else if (c === '\n') {
      endCommand()
      for (const h of heredocs.splice(0)) {
        const body: string[] = []
        for (;;) {
          if (i + 1 >= s.length) break
          const stop = s.indexOf('\n', i + 1)
          const line = s.slice(i + 1, stop < 0 ? s.length : stop)
          i = stop < 0 ? s.length : stop
          if ((h.tabs ? line.replace(/^\t+/, '') : line) === h.end) break
          body.push(line)
        }
        const text = body.join('\n')
        h.cmd.text.push(text)
        // Without quotes around the end word, the shell runs the $(...) inside the text
        if (!h.plain) for (const m of text.matchAll(/(?<!\\)\$\(/g)) h.cmd.nested.push('enter', ...commandsAt(text.slice(m.index + 2, closing(text, '(', m.index + 2)), depth + 1), 'leave')
      }
    } else if (/\s/.test(c)) endWord()
    else { word += c; has = true }
  }
  endCommand()
  return { steps, broken }
}

/** Take away what comes before the program: `if`, `X=1`, `sudo -E`, `timeout 60`, `docker exec app`. */
function unwrap(all: string[]): ShellCommand {
  let words = all
  const env = () => all.slice(0, all.length - words.length).filter(w => ASSIGNMENT.test(w))
  let elsewhere = false
  for (;;) {
    const first = words[0]
    if (first === undefined) break
    if (ASSIGNMENT.test(first) || BEFORE_COMMAND.has(first)) { words = words.slice(1); continue }
    if (first === 'function') { words = words.slice(2); continue }
    const tool = base(first)
    const container = CONTAINERS.has(tool) && words.some(w => w === 'exec' || w === 'run')
    if (!LAUNCHERS.has(tool) && !container) break
    const at = words.findIndex((w, i) => i > 0 && STARTS.has(base(w).replace(/(?<=.)@.*/, '')))
    if (at < 0) {
      // `sudo ./setup.sh`, `timeout 60 make`
      const own = words.findIndex((w, i) => i > 0 && !/^-|^[\d.]+[smhd]?$|^[A-Za-z_]\w*=/.test(w))
      if (!container && own > 0 && (/^(?:\.{0,2}\/|~\/)|\.sh$/.test(words[own]) || base(words[own]) === 'make')) { words = words.slice(own); continue }
      break
    }
    if (container) elsewhere = true
    words = words.slice(at)
  }
  const set = env()
  return { words, ...(elsewhere ? { elsewhere } : {}), ...(set.length ? { env: set } : {}) }
}

/** What a shell was given to run: a script in -c, a file, or nothing (it reads standard input). */
function shellInput(args: string[]): { script?: string; file?: string } {
  let script = false
  for (let i = 0; i < args.length; i++) {
    const a = args[i]
    if (/^[-+][a-zA-Z]*[oO]$/.test(a)) { i++; if (a.includes('c')) script = true }
    else if (a === '--command' || /^-[a-zA-Z]*c[a-zA-Z]*$/.test(a)) script = true
    else if (!/^[-+]./.test(a) && a !== '-') return script ? { script: a } : { file: a }
  }
  return {}
}

/** The text a command writes to its output, when the line itself has it. */
function output(cmd: Raw): string | undefined {
  const tool = base(cmd.words[0])
  if (tool === 'echo' || tool === 'printf') return cmd.words.slice(1).filter(w => !/^-[neE]+$/.test(w)).join(' ').replace(/\\n/g, '\n')
  if (!PASS_ON.has(tool)) return undefined
  return cmd.text.length ? cmd.text.join('\n') : cmd.pipedFrom && output(cmd.pipedFrom)
}

const withEnv = (steps: ShellStep[], env: string[] = []): ShellStep[] => env.length ? steps.map(s => typeof s === 'string' ? s : { ...s, env: [...env, ...s.env ?? []] }) : steps

function commandsAt(line: string, depth: number): ShellStep[] {
  if (depth > MAX_DEPTH) return []
  const { steps, broken } = parse(line, depth)
  const out: ShellStep[] = []
  const files = new Map<string, string>()
  // What a shell was given to run also gets the variables set in front of that shell
  const inside = (script: string, env: string[] = []) => { out.push('enter', ...withEnv(commandsAt(script, depth + 1), env), 'leave') }

  for (const raw of steps) {
    if (typeof raw === 'string') { out.push(raw); continue }
    out.push(...raw.nested)
    const cmd = unwrap(raw.words)
    const { words } = cmd
    const tool = base(words[0])
    const input = raw.text.length ? raw.text.join('\n') : raw.pipedFrom && output(raw.pipedFrom)

    // `cat > a.sh <<EOF`, then `bash a.sh`
    const text = output(raw)
    const targets = tool === 'tee' ? [...raw.writes, ...words.slice(1)] : raw.writes
    if (text !== undefined) for (const file of targets) files.set(file.replace(/^\.\//, ''), `${files.get(file.replace(/^\.\//, '')) ?? ''}${text}\n`)
    const script = targets.some(file => /\.(?:sh|bash|zsh|ksh|command)$/.test(file)) || /^#!.*sh\b/.test(text ?? '')
    if (text !== undefined && targets.length && script) out.push(...commandsAt(text, depth + 1).map(s => typeof s === 'string' ? s : { ...s, elsewhere: true }))
    const written = (file: string | undefined) => file === undefined ? undefined : files.get(file.replace(/^\.\//, ''))

    if (SHELLS.has(tool) || tool === 'su') {
      const { script, file } = shellInput(words.slice(1))
      const given = script ?? (file === undefined ? input : written(file))
      if (given !== undefined) inside(given, cmd.env)
      else if (file !== undefined && tool !== 'su') out.push({ ...cmd, script: file })
    } else if (tool === 'eval') out.push(...withEnv(commandsAt(words.slice(1).join(' '), depth + 1), cmd.env))
    else if (tool === 'source' || tool === '.') { const body = written(words[1]); if (body !== undefined) out.push(...commandsAt(body, depth + 1)); else if (words[1]) out.push({ ...cmd, script: words[1], sourced: true }) }
    else if (written(words[0]) !== undefined) inside(written(words[0]) as string, cmd.env)
    else {
      // `echo x | xargs npm install`
      if (input !== undefined && raw.words.some(w => base(w) === 'xargs')) words.push(...input.split(/\s+/).filter(Boolean))
      if (words.length) out.push(words[0].includes('/') && !STARTS.has(tool) && !/^g?make$/.test(tool) ? { ...cmd, script: words[0], direct: true } : cmd)
      // Text for a program not known to only read it, such as ssh
      if (raw.text.length && !TEXT_ONLY.has(tool) && !(PASS_ON.has(tool) && raw.pipesTo)) inside(raw.text.join('\n'))
      else if (tool === 'ssh' && input !== undefined) inside(input)
    }
  }
  // Quotes that never close: the reading above may be wrong, so look at each part as well
  if (broken) for (const part of line.split(/&&|\|\||;|\||\n/)) out.push(unwrap(part.trim().split(/\s+/).map(w => w.replace(/^['"]|['"]$/g, ''))))
  return out
}

/** Every command a shell line would run, in order. */
export function shellSteps(line: string): ShellStep[] {
  return commandsAt(line, 0)
}
