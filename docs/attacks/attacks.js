/* The attack diagrams. The story lives in the HTML (<ol> of steps), so it reads without JavaScript.
   Each step may carry:  data-flow="from>to:kind:label|..."  (kind: bad, ok, stop)
                         data-state="node:bad,node:ok"       (stays until a later step changes it) */
(() => {
  document.documentElement.classList.add('js')
  const calm = matchMedia('(prefers-reduced-motion: reduce)')
  const narrow = matchMedia('(max-width: 640px)')
  const R = 38
  const ICONS = {
    foe: 'M-15 -3H15M-9 -3L-6 -15H6L9 -3M-10 6a4 4 0 1 0 8 0a4 4 0 1 0-8 0M2 6a4 4 0 1 0 8 0a4 4 0 1 0-8 0M-2 5H2',
    person: 'M-7 -8a7 7 0 1 0 14 0a7 7 0 1 0-14 0M-15 16c0-9 6-13 15-13s15 4 15 13',
    people: 'M-12 -6a6 6 0 1 0 12 0a6 6 0 1 0-12 0M-18 14c0-7 5-10 12-10s12 3 12 10M5 -11a5.500 5.500 0 1 1 3 10M10 4c5 1 8 4 8 10',
    shop: 'M-16 -8L0 -16L16 -8V9L0 17L-16 9ZM-16 -8L0 0L16 -8M0 0V17',
    laptop: 'M-14 -13H14V7H-14ZM-19 13H19',
    globe: 'M-16 0a16 16 0 1 0 32 0a16 16 0 1 0-32 0M-16 0H16M0 -16c9 9 9 23 0 32M0 -16c-9 9-9 23 0 32',
    wallet: 'M-16 -9H14V13H-16ZM-16 -9L8 -15V-9M14 -2H6a4 4 0 0 0 0 8H14',
    key: 'M-14 4a7 7 0 1 0 14 0a7 7 0 1 0-14 0M-2 0L14 -14M8 -9L13 -4M3 -4L7 0',
    folder: 'M-16 12V-12H-5L-1 -7H16V12Z',
    robot: 'M-13 -7H13V13H-13ZM0 -7V-15M-6 1V4M6 1V4M-5 9H5',
    mail: 'M-16 -10H16V11H-16ZM-16 -9L0 3L16 -9',
  }
  // Column 0 to 3, row 0 to 1. On a phone the diagram turns on its side.
  const SCENES = {
    hijack: { foe: ['foe', 'Attacker', 0, 0], author: ['person', 'Author', 0, 1], npm: ['shop', 'npm', 1, .5], dev: ['laptop', 'Developer', 2, .5], users: ['people', 'Website visitors', 3, .5] },
    worm: { foe: ['foe', 'Attacker', 0, .5], npm: ['shop', 'npm', 1, .5], a: ['laptop', 'Developer A', 2, 0], leak: ['globe', 'Public page', 3, 0], b: ['laptop', 'Developer B', 2, 1], c: ['people', 'And so on', 3, 1] },
    install: { foe: ['foe', 'Attacker', 0, .5], npm: ['shop', 'npm', 1, .5], dev: ['laptop', 'Your computer', 2, .5], keys: ['key', 'Your passwords', 3, .5] },
    lookalike: { dev: ['laptop', 'You', 0, .5], real: ['shop', 'cross-env', 1.5, 0], fake: ['shop', 'crossenv', 1.5, 1], foe: ['foe', 'Attacker', 3, 1] },
    stranger: { author: ['person', 'Author', 0, 0], foe: ['foe', 'Helpful stranger', 0, 1], pkg: ['shop', 'event-stream', 1, 0], hid: ['shop', 'flatmap-stream', 1, 1], app: ['wallet', 'Wallet app', 2, .5], users: ['people', 'Wallet owners', 3, .5] },
    interview: { foe: ['foe', 'Fake recruiter', 0, 1], repo: ['folder', 'Test project', 1.5, 0], dev: ['laptop', 'You', 3, 1] },
    aitool: { foe: ['foe', 'Attacker', 0, .5], npm: ['shop', 'npm', 1, .5], ai: ['robot', 'AI assistant', 2, .5], inbox: ['mail', 'Your customer', 3, 0], copy: ['foe', 'Secret copy', 3, 1] },
  }
  SCENES.invisible = { foe: ['foe', 'Attacker', 0, .5], code: ['folder', 'Program code', 1, .5], rev: ['person', 'Reviewer', 2, 0], dev: ['laptop', 'Your computer', 2, 1], keys: ['key', 'Your passwords', 3, 1] }
  SCENES.invented = { ai: ['robot', 'AI assistant', 0, 0], foe: ['foe', 'Attacker', 0, 1], npm: ['shop', 'npm', 1.5, 1], dev: ['laptop', 'Your computer', 3, .5] }
  SCENES.agent = { foe: ['foe', 'Attacker', 0, .5], repo: ['folder', 'A project', 1, .5], ai: ['robot', 'AI assistant', 2, 0], dev: ['laptop', 'Your computer', 2, 1], keys: ['key', 'Your passwords', 3, 1] }
  const PT = {
    'A project': 'Um projeto', 'Look before you install.': 'Olha antes de instalar.',
    Attacker: 'Atacante', Author: 'Autor', Developer: 'Programador', 'Website visitors': 'Visitantes do site', 'Developer A': 'Programador A', 'Developer B': 'Programador B',
    'Public page': 'Página pública', 'And so on': 'E assim por diante', 'Your computer': 'O teu computador', 'Your passwords': 'As tuas passwords', You: 'Tu', 'Helpful stranger': 'Desconhecido',
    'Wallet app': 'App de carteira', 'Wallet owners': 'Donos das carteiras', 'Fake recruiter': 'Falso recrutador', 'Test project': 'Projeto de teste', 'AI assistant': 'Assistente de IA',
    'Your customer': 'O teu cliente', 'Secret copy': 'Cópia secreta', 'Program code': 'Código', Reviewer: 'Revisor',
    Play: 'Ver', Pause: 'Pausa', 'Play again': 'Ver outra vez', Copied: 'Copiado', 'Copy command': 'Copiar comando', 'Select and copy': 'Seleciona e copia',
  }
  const say = (node, text) => node.closest('[lang]').lang.startsWith('pt') && PT[text] || text
  let beams = 0
  const NS = 'http://www.w3.org/2000/svg'
  const el = (name, attrs, parent, text) => {
    const n = document.createElementNS(NS, name)
    for (const k in attrs) n.setAttribute(k, attrs[k])
    if (text) n.textContent = text
    parent?.append(n)
    return n
  }

  function player(root) {
    const scene = SCENES[root.dataset.scene]
    const steps = [...root.querySelectorAll('ol > li')]
    const stage = root.querySelector('.stage')
    const [prev, next, play] = ['prev', 'next', 'play'].map(k => root.querySelector(`[data-do="${k}"]`))
    const dots = root.querySelector('.dots')
    steps.forEach(() => dots.append(document.createElement('i')))
    let at = 0, timer = null, running = []

    const pos = id => {
      const [, , c, r] = scene[id]
      return narrow.matches ? [92 + r * 176, 84 + c * 164] : [120 + c * 240, 78 + r * 172]
    }
    function draw() {
      running.forEach(a => a.cancel())
      running = []
      stage.textContent = ''
      const svg = el('svg', { viewBox: narrow.matches ? '0 0 360 660' : '0 0 960 350', role: 'img', 'aria-label': steps[at].querySelector('b').textContent }, stage)
      const state = {}
      steps.slice(0, at + 1).forEach(s => (s.dataset.state || '').split(',').filter(Boolean).forEach(x => { const [n, v] = x.split(':'); state[n] = v }))
      const seen = new Map()
      steps.slice(0, at).forEach(s => flows(s).forEach(f => { if (f.kind !== 'stop') seen.set(f.from + f.to, f) }))
      const now = flows(steps[at])
      const light = el('g', {}, svg), under = el('g', {}, svg), nodes = el('g', {}, svg), over = el('g', {}, svg), top = el('g', {}, svg)
      // Once depguard stops it, what came after never happened: leave those lines out.
      const stopped = now.some(f => f.kind === 'stop')
      for (const f of seen.values()) if (!(stopped && state[f.from] === 'ok')) line(f, under, '')
      now.forEach((f, i) => {
        const [a, b] = line(f, under, f.kind)
        const mid = f.kind === 'stop' ? .5 : 1
        const end = [a[0] + (b[0] - a[0]) * mid, a[1] + (b[1] - a[1]) * mid]
        const dot = el('circle', { class: `dot ${f.kind}`, r: 7, cx: end[0], cy: end[1] }, over)
        if (!calm.matches) {
          running.push(dot.animate([{ transform: `translate(${a[0] - end[0]}px, ${a[1] - end[1]}px)`, opacity: 0 }, { opacity: 1, offset: .12 }, { opacity: 1, offset: .85 }, { transform: 'none', opacity: 0 }],
            { duration: 1900, delay: i * 500, iterations: Infinity, easing: 'ease-in-out', fill: 'backwards' }))
        }
        const m = [(a[0] + b[0]) / 2, (a[1] + b[1]) / 2]
        // Two lines stopped at the same source are one look: a single eye, between them.
        if (f.kind === 'stop') {
          const twin = now.filter(x => x.kind === 'stop' && x.from === f.from)
          if (twin[0] !== f) return
          if (twin.length > 1) {
            const ends = twin.map(x => pos(x.to)), s = pos(f.from)
            m[0] = (s[0] + ends.reduce((t, e) => t + e[0], 0) / ends.length) / 2
            m[1] = (s[1] + ends.reduce((t, e) => t + e[1], 0) / ends.length) / 2
          }
          // depguard is the eye: it opens on the line and lights up where the attack comes from.
          const s = pos(f.from), d = Math.hypot(s[0] - m[0], s[1] - m[1]), v = [(s[0] - m[0]) / d, (s[1] - m[1]) / d], w = 46
          const fade = el('linearGradient', { id: `beam${++beams}`, gradientUnits: 'userSpaceOnUse', x1: m[0], y1: m[1], x2: s[0] + v[0] * R, y2: s[1] + v[1] * R }, light)
          el('stop', { 'stop-color': '#1f7a4d', 'stop-opacity': .2 }, fade)
          el('stop', { offset: 1, 'stop-color': '#1f7a4d', 'stop-opacity': 0 }, fade)
          const far = [s[0] + v[0] * R, s[1] + v[1] * R]
          const beam = el('path', { fill: `url(#beam${beams})`, d: `M${m}L${far[0] - v[1] * w},${far[1] + v[0] * w}L${far[0] + v[1] * w},${far[1] - v[0] * w}Z` }, light)
          const k = narrow.matches ? .9 : 1
          const g = el('g', { class: 'mark', transform: `translate(${m[0] - 32 * k} ${m[1] - 32 * k}) scale(${k})` }, top)
          const lids = el('g', { class: 'lids' }, g)
          el('path', { class: 'lens', d: 'M4 32Q32 -13 60 32Q32 77 4 32Z' }, lids)
          const look = el('g', { transform: `translate(${v[0] * 7} ${v[1] * 3})` }, lids)
          el('circle', { class: 'iris', cx: 32, cy: 32, r: 16 }, look)
          el('circle', { class: 'pupil', cx: 32, cy: 32, r: 7.5 }, look)
          el('circle', { class: 'glint', cx: 38, cy: 26, r: 3.4 }, look)
          if (!calm.matches) {
            running.push(lids.animate([{ transform: 'scaleY(.04)' }, { transform: 'none' }], { duration: 420, delay: 250, easing: 'ease-out', fill: 'backwards' }))
            running.push(beam.animate([{ opacity: 0 }, { opacity: 1 }], { duration: 600, delay: 700, easing: 'ease-out', fill: 'backwards' }))
          }
        }
        if (f.label) {
          // Beside a steep line, above a flat one, so the label never covers a name.
          const w = f.label.length * 8.6 + 20, dx = b[0] - a[0], twins = f.kind === 'stop' && now.filter(x => x.kind === 'stop' && x.from === f.from).length > 1, steep = twins || Math.abs(b[1] - a[1]) > Math.abs(dx), halted = f.kind === 'stop'
          const wide = narrow.matches ? 360 : 960
          let side = twins ? 1 : Math.abs(dx) > 5 ? (Math.abs(m[0] - wide / 2) < 5 ? 1 : Math.sign(m[0] - wide / 2)) : m[0] > wide / 2 + 5 ? -1 : 1
          const dy = steep ? 0 : halted ? -44 : w > Math.abs(dx) ? -(R + 20) : -24
          // No room on that side: the other one, rather than over the eye.
          const reach = w + (halted ? 38 : 18)
          if (steep && (side > 0 ? m[0] + reach > wide + 8 : m[0] < reach - 8)) side = -side
          const want = steep ? m[0] + side * (w / 2 + (halted ? 34 : 14)) : m[0]
          const x = Math.min(Math.max(want, w / 2 + 4), wide - 4 - w / 2)
          const g = el('g', { class: `tag ${f.kind}` }, halted ? top : over)
          el('rect', { x: x - w / 2, y: m[1] + dy - 14, width: w, height: 28, rx: 6 }, g)
          el('text', { x, y: m[1] + dy + 5 }, g, f.label)
        }
      })
      for (const id in scene) {
        const [icon, label] = scene[id], [x, y] = pos(id)
        const g = el('g', { class: `node ${icon === 'foe' ? 'foe' : state[id] || ''}`, transform: `translate(${x} ${y})` }, nodes)
        el('rect', { class: 'plate', x: -R, y: -R, width: R * 2, height: R * 2, rx: 16 }, g)
        el('path', { class: 'ic', d: ICONS[icon] }, g)
        el('text', { y: R + 21 }, g, say(root, label))
      }
      steps.forEach((s, i) => s.classList.toggle('on', i === at))
      if (stopped) {
        const sign = document.createElement('p')
        sign.className = 'sign'
        const b = document.createElement('b'), t = document.createElement('span')
        b.textContent = 'depguard'; t.textContent = say(root, 'Look before you install.')
        sign.append(b, t)
        stage.append(sign)
      }
      // Hidden steps do not count, so start the numbering at the current one.
      steps[0].parentNode.style.counterReset = `s ${at}`
      ;[...dots.children].forEach((d, i) => d.classList.toggle('done', i <= at))
      prev.disabled = at === 0
      next.disabled = at === steps.length - 1
    }
    function flows(s) {
      return (s.dataset.flow || '').split('|').filter(Boolean).map(x => {
        const [path, kind, label] = x.split(':'), [from, to] = path.split('>')
        return { from, to, kind, label }
      })
    }
    function line(f, parent, cls) {
      const p = pos(f.from), q = pos(f.to), d = Math.hypot(q[0] - p[0], q[1] - p[1]), gap = R + 12
      const u = [(q[0] - p[0]) / d, (q[1] - p[1]) / d]
      // The name sits under the icon: a line that leaves or arrives from below keeps clear of it.
      const down = u[1] > .5 ? 20 : 0, up = u[1] < -.5 ? 20 : 0
      const a = [p[0] + u[0] * (gap + down), p[1] + u[1] * (gap + down)], b = [q[0] - u[0] * (gap + up), q[1] - u[1] * (gap + up)]
      const g = el('g', {}, parent)
      const stopAt = f.kind === 'stop' && cls ? [(a[0] + b[0]) / 2, (a[1] + b[1]) / 2] : b
      el('path', { class: `edge ${cls}`, d: `M${a}L${stopAt}` }, g)
      if (stopAt !== b) el('path', { class: 'edge', d: `M${stopAt}L${b}`, 'stroke-dasharray': '2 9' }, g)
      const h = [b[0] - u[0] * 11, b[1] - u[1] * 11], n = [-u[1] * 7, u[0] * 7]
      el('path', { class: `edge ${stopAt === b ? cls : ''}`, d: `M${h[0] + n[0]},${h[1] + n[1]}L${b}L${h[0] - n[0]},${h[1] - n[1]}` }, g)
      return [a, b]
    }
    const stop = () => { clearInterval(timer); timer = null; play.textContent = say(root, at === steps.length - 1 ? 'Play again' : 'Play') }
    const go = i => { at = Math.max(0, Math.min(steps.length - 1, i)); draw() }
    prev.addEventListener('click', () => { go(at - 1); stop() })
    next.addEventListener('click', () => { go(at + 1); stop() })
    play.addEventListener('click', () => {
      if (timer) return stop()
      if (at === steps.length - 1) go(0)
      play.textContent = say(root, 'Pause')
      timer = setInterval(() => { go(at + 1); if (at === steps.length - 1) stop() }, 5500)
    })
    narrow.addEventListener('change', draw)
    stage.hidden = false
    draw()
    return stop
  }

  const stops = new Map([...document.querySelectorAll('.player')].map(p => [p, player(p)]))

  // Tabs. Each attack keeps its own address: /attacks#worm
  const panels = [...document.querySelectorAll('.atk[id]')]
  const bar = document.querySelector('.atk-tabs')
  if (bar && panels.length > 1) {
    bar.hidden = false
    const tabs = panels.map(p => {
      const b = document.createElement('button')
      b.type = 'button'; b.textContent = p.dataset.tab; b.id = `tab-${p.id}`
      b.setAttribute('role', 'tab'); b.setAttribute('aria-controls', p.id)
      p.setAttribute('role', 'tabpanel'); p.setAttribute('aria-labelledby', b.id)
      b.addEventListener('click', () => { history.replaceState(null, '', `#${p.id}`); show(p) })
      bar.append(b)
      return b
    })
    function show(p) {
      panels.forEach((x, i) => {
        x.hidden = x !== p
        tabs[i].setAttribute('aria-selected', String(x === p))
        tabs[i].tabIndex = x === p ? 0 : -1
        if (x !== p) x.querySelectorAll('.player').forEach(q => stops.get(q)?.())
      })
      const t = tabs[panels.indexOf(p)]
      bar.scrollTo({ left: t.offsetLeft - bar.offsetLeft - 40 })
    }
    bar.addEventListener('keydown', e => {
      const step = { ArrowRight: 1, ArrowLeft: -1 }[e.key]
      if (!step) return
      e.preventDefault()
      const t = tabs[(tabs.indexOf(document.activeElement) + step + tabs.length) % tabs.length]
      t.click(); t.focus()
    })
    const fromHash = () => panels.find(p => `#${p.id}` === location.hash) || panels[0]
    addEventListener('hashchange', () => show(fromHash()))
    show(fromHash())
  }

  // Follows the mouse with a small delay. When the mouse rests, it looks around by itself, in quick jumps.
  const lookAround = eye => {
    if (matchMedia('(prefers-reduced-motion: reduce)').matches) return
    const iris = eye.querySelector('.iris'), pupil = eye.querySelector('.pupil'), lids = eye.querySelector('.open'), light = eye.querySelector('.light'), signal = eye.querySelector('.signal')
    const tracks = eye.querySelector('.tracks').getAttribute('d').split(/(?=M)/)
    const REST = 2200
    let x = 0, y = 0, tx = 0, ty = 0, size = 1, mouse = null, moved = -Infinity, jump = 0, blink = performance.now() + 2500, visible = false, frame = 0, pulse = 0, shy = null
    // When you point at what is private, it looks the other way.
    document.querySelectorAll('[data-private]').forEach(p => {
      p.addEventListener('pointerenter', () => { shy = p })
      p.addEventListener('pointerleave', () => { shy = null })
    })
    addEventListener('pointermove', e => { if (e.pointerType !== 'touch') { mouse = e; moved = performance.now() } }, { passive: true })
    const step = now => {
      const following = !shy && mouse && now - moved < REST
      if (shy) {
        const r = eye.getBoundingClientRect(), p = shy.getBoundingClientRect()
        tx = p.left + p.width / 2 > r.left + r.width / 2 ? -52 : 52; ty = p.top > r.top ? -9 : 9
        jump = now + 600
      } else if (following) {
        const r = eye.getBoundingClientRect(), dx = mouse.clientX - (r.left + r.width / 2), dy = mouse.clientY - (r.top + r.height / 2)
        // The further the mouse, the more it turns, up to the corner of the eye.
        const far = Math.hypot(dx, dy) || 1, turn = far / (far + 160)
        tx = dx / far * turn * 58; ty = dy / far * turn * 24
        jump = now + 500
      } else if (now > jump) {
        const centre = Math.random() < .35
        tx = centre ? 0 : (Math.random() * 2 - 1) * 46; ty = centre ? 0 : (Math.random() * 2 - 1) * 13
        jump = now + 700 + Math.random() * 2300
      }
      const speed = following ? .16 : .3
      x += (tx - x) * speed; y += (ty - y) * speed
      size += ((shy ? .86 : following ? 1.14 : 1) - size) * .05
      iris.setAttribute('transform', `translate(${x.toFixed(2)} ${y.toFixed(2)})`)
      // The reflection moves a little less than the eye, as light from a window does.
      light.setAttribute('transform', `translate(${(x * .86).toFixed(2)} ${(y * .8).toFixed(2)})`)
      pupil.style.transform = `scale(${size.toFixed(3)})`
      // A signal runs along one track into the pupil.
      if (now > pulse) {
        signal.setAttribute('d', tracks[Math.floor(Math.random() * tracks.length)])
        signal.animate([{ strokeDashoffset: 30, opacity: 0 }, { opacity: 1, offset: .2 }, { strokeDashoffset: -100, opacity: 1 }], { duration: 750, easing: 'ease-in' })
        pulse = now + 900 + Math.random() * 1600
      }
      if (now > blink) {
        lids.animate([{ transform: 'none' }, { transform: 'scaleY(.05)', offset: .4 }, { transform: 'none' }], { duration: 190, easing: 'ease-in-out' })
        blink = now + (Math.random() < .15 ? 260 : 2400 + Math.random() * 4200)
      }
      frame = visible ? requestAnimationFrame(step) : 0
    }
    // Nothing runs while the eye is off screen.
    new IntersectionObserver(([e]) => { visible = e.isIntersecting; if (visible && !frame) frame = requestAnimationFrame(step) }).observe(eye)
  }

  // Green, like the eyes of the person who makes depguard. Drawn here because each copy needs its own ids.
  const drawEye = (box, n) => {
    const shape = 'M10 65Q120 -35 230 65Q120 165 10 65Z', id = x => `eye${n}-${x}`
    // The iris is a circuit. Its solder points are bits: outer ring, then inner ring, clockwise from the top.
    const bits = [...'depguard'].map(c => c.charCodeAt(0).toString(2).padStart(8, '0')).join('')
    const at = (r, a) => `${(120 + r * Math.sin(a)).toFixed(1)} ${(65 - r * Math.cos(a)).toFixed(1)}`
    const tracks = [], points = []
    for (let i = 0; i < 32; i++) {
      const a = i * Math.PI / 16, b = a + (Math.floor(i / 4) % 2 ? 1 : -1) * Math.PI / 64, end = i % 4 === 1 ? 32.5 : 36.5, bend = i % 2 ? 25 : 28.5
      tracks.push(`M${at(end, b)}L${at(bend + 2.6, b)}L${at(bend, a)}L${at(18, a)}`)
      const point = where => points.push(`M${where}m-1.6 0a1.6 1.6 0 1 0 3.2 0a1.6 1.6 0 1 0 -3.2 0`)
      if (bits[i] === '1') point(at(end, b))
      if (bits[32 + i] === '1') point(at(i % 2 ? 22 : 23.5, a))
    }
    box.innerHTML = `<svg viewBox="0 0 240 130" role="img"><defs>
      <radialGradient id="${id('iris')}"><stop offset=".35" stop-color="#1f7a4d"/><stop offset=".8" stop-color="#12573a"/><stop offset="1" stop-color="#06281b"/></radialGradient>
      <radialGradient id="${id('white')}" cy=".55"><stop offset=".45" stop-color="#fff"/><stop offset="1" stop-color="#d5ddeb"/></radialGradient>
      <linearGradient id="${id('shade')}" x2="0" y2="1"><stop offset="0" stop-color="#0d1a33" stop-opacity=".38"/><stop offset=".42" stop-color="#0d1a33" stop-opacity="0"/></linearGradient>
      <clipPath id="${id('shape')}"><path d="${shape}"/></clipPath></defs>
      <g class="open"><path fill="url(#${id('white')})" d="${shape}"/><g clip-path="url(#${id('shape')})"><g class="iris"><circle fill="url(#${id('iris')})" cx="120" cy="65" r="39"/><path class="tracks" d="${tracks.join('')}"/><path class="signal" pathLength="100" d="${tracks[0]}"/><path class="points" d="${points.join('')}"/><circle class="pupil" cx="120" cy="65" r="17"/></g><g class="light"><circle cx="131" cy="53" r="6.5"/><circle cx="110" cy="77" r="2.6" opacity=".5"/></g><rect fill="url(#${id('shade')})" width="240" height="130"/></g><path class="rim" d="${shape}"/></g>
      <path class="lid" d="M10 65Q120 135 230 65M52 87L42 104M94 98L90 117M146 98L150 117M188 87L198 104"/></svg>`
  }

  // The light over the note with the hidden order: follows the pointer, and passes by once on its own.
  document.querySelectorAll('[data-light]').forEach(paper => {
    const sheet = paper.querySelector('.sheet'), button = paper.querySelector('button')
    const light = (x, y, r) => { paper.style.setProperty('--x', x); paper.style.setProperty('--y', y); paper.style.setProperty('--r', r) }
    let touched = false
    const follow = e => {
      touched = true
      const box = sheet.getBoundingClientRect()
      light(`${e.clientX - box.left}px`, `${e.clientY - box.top}px`, '150px')
    }
    sheet.addEventListener('pointermove', follow)
    sheet.addEventListener('pointerdown', follow)
    sheet.addEventListener('pointerleave', () => paper.style.setProperty('--r', '0px'))
    button.addEventListener('click', () => {
      touched = true
      const on = paper.classList.toggle('lit')
      button.setAttribute('aria-pressed', String(on))
      button.textContent = on ? button.dataset.on : button.dataset.off
      paper.querySelector('.night').setAttribute('aria-hidden', String(!on))
      paper.querySelector('.day').setAttribute('aria-hidden', String(on))
    })
    if (matchMedia('(prefers-reduced-motion: reduce)').matches) return
    const seen = new IntersectionObserver(([e]) => {
      if (!e.isIntersecting) return
      seen.disconnect()
      const start = performance.now(), order = paper.querySelector('.night .order')
      const pass = now => {
        const t = (now - start) / 3200
        if (touched) return
        if (t >= 1) { paper.style.setProperty('--r', '0px'); return }
        light(`${(6 + t * 88).toFixed(1)}%`, `${order.offsetTop + order.offsetHeight / 2}px`, '110px')
        requestAnimationFrame(pass)
      }
      requestAnimationFrame(pass)
    }, { threshold: .7 })
    seen.observe(paper)
  })

  // For those who look under the hood.
  if (document.querySelector('[data-eye]')) {
    console.log(document.documentElement.lang.startsWith('pt')
      ? '%cdepguard%c\nGostas de ver como as coisas são feitas. Nós também.\nA íris do olho tem 64 pontos possíveis: aceso é 1, apagado é 0. Começa em cima, no anel de fora.\nhttps://github.com/mopanc/depguard'
      : '%cdepguard%c\nYou like to see how things are made. So do we.\nThe iris of the eye has room for 64 points: lit is 1, dark is 0. Start at the top, on the outer ring.\nhttps://github.com/mopanc/depguard', 'font: 600 20px sans-serif; color: #1f7a4d', '')
  }

  // The eye is open only if the last look at npm is recent. No news in a day, and it shuts.
  const eyes = [...document.querySelectorAll('[data-eye]')]
  if (eyes.length) {
    eyes.forEach(drawEye)
    const read = url => fetch(url).then(r => (r.ok ? r.json() : Promise.reject(new Error(String(r.status))))).then(s => (Number.isNaN(Date.parse(s.lastRun)) ? Promise.reject(new Error('no date')) : s))
    read('/api/watch').catch(() => read('/data/watch-stats.json')).then(s => {
      const hours = Math.max(0, (Date.now() - Date.parse(s.lastRun)) / 36e5), open = hours < 24
      for (const eye of eyes) {
        const pt = eye.closest('[lang]').lang.startsWith('pt'), locale = pt ? 'pt-PT' : 'en-GB', near = eye.parentElement
        const ago = new Intl.RelativeTimeFormat(locale, { numeric: 'always' }).format(hours < 1 ? -Math.max(1, Math.round(hours * 60)) : hours < 48 ? -Math.round(hours) : -Math.round(hours / 24), hours < 1 ? 'minute' : hours < 48 ? 'hour' : 'day')
        const n = v => Number(v).toLocaleString(pt ? 'pt-PT' : 'en-US')
        const since = new Date(s.since).toLocaleDateString(locale, { day: 'numeric', month: 'long', year: 'numeric' })
        eye.dataset.eye = open ? 'open' : 'shut'
        eye.firstElementChild.setAttribute('aria-label', pt ? (open ? 'Olho aberto: a vigia está a funcionar' : 'Olho fechado: a vigia está parada') : (open ? 'Open eye: the watch is running' : 'Shut eye: the watch has stopped'))
        near.querySelector('[data-eye-text]').textContent = pt
          ? (open ? `Olhámos para o npm pela última vez ${ago}.` : `O olho está fechado: a última vez que olhámos para o npm foi ${ago}. As verificações no teu computador continuam a funcionar.`)
          : (open ? `We last looked at npm ${ago}.` : `The eye is shut: we last looked at npm ${ago}. The checks on your computer still work.`)
        const numbers = near.querySelector('[data-eye-numbers]')
        numbers.textContent = pt ? `${n(s.packagesWatched)} pacotes vigiados e ${n(s.releasesAnalysed)} versões novas analisadas desde ${since}.` : `${n(s.packagesWatched)} packages watched and ${n(s.releasesAnalysed)} new versions analysed since ${since}.`
        numbers.hidden = false
        if (open) lookAround(eye)
      }
    }).catch(() => eyes.forEach(eye => { eye.dataset.eye = 'shut' }))
  }

  // Case page: reveal buttons, copy buttons and the phone menu
  document.querySelectorAll('[data-toggle]').forEach(b => b.addEventListener('click', () => {
    const on = document.getElementById(b.dataset.toggle).classList.toggle(b.dataset.class)
    b.setAttribute('aria-pressed', String(on))
    b.textContent = on ? b.dataset.off : b.dataset.on
    document.querySelectorAll(`[data-swap-in="${b.dataset.toggle}"]`).forEach(x => { x.innerHTML = on ? x.dataset.b : x.dataset.a })
  }))
  // The home page has its own copy buttons and menu.
  if (document.querySelector('[data-page]')) return
  document.querySelectorAll('[data-copy]').forEach(b => b.addEventListener('click', async () => {
    try { await navigator.clipboard.writeText(b.dataset.copy); b.textContent = say(b, 'Copied') } catch { b.textContent = say(b, 'Select and copy') }
    setTimeout(() => { b.textContent = say(b, 'Copy command') }, 1600)
  }))
  const menu = document.querySelector('.menu-btn'), nav = document.getElementById('main-nav')
  menu?.addEventListener('click', () => menu.setAttribute('aria-expanded', String(nav.classList.toggle('open'))))
})()
