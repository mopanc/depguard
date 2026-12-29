/* The attack diagrams. The story lives in the HTML (<ol> of steps), so it reads without JavaScript.
   Each step:   data-flow="from>to"  data-say="what happens"  data-tech="the technical detail"  data-when="time, when known"
                data-hit="lane,lane" (in the attacker's hands from here on)  data-calm (nothing bad yet)
   Last <li class="guard">:  data-at="the step it changes"
                data-kind="stop" (holds or blocks it before it runs), "warn" (shows it, if you run the check first)
                or "after" (finds it only after the warning, so no wall is drawn) */
(() => {
  document.documentElement.classList.add('js')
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
  // The lanes, from left to right: icon, name, who it is.
  const SCENES = {
    hijack: { foe: ['foe', 'Attacker', 'wants to reach millions'], author: ['person', 'Author', 'writes chalk and debug'], npm: ['shop', 'npm', 'where code is shared'], dev: ['laptop', 'Developer', 'builds a website'], users: ['globe', 'Website', 'used by visitors'] },
    worm: { foe: ['foe', 'Attacker', 'starts it once'], npm: ['shop', 'npm', 'where code is shared'], a: ['laptop', 'Developer A', 'also publishes'], leak: ['globe', 'Public page', 'anyone can read it'], b: ['laptop', 'Developer B', 'the next one'] },
    install: { foe: ['foe', 'Attacker', 'took over an account'], npm: ['shop', 'npm', 'where code is shared'], dev: ['laptop', 'Your computer', 'installs a package'], keys: ['key', 'Your passwords', 'saved on it'] },
    lookalike: { foe: ['foe', 'Attacker', 'owns the copy'], fake: ['shop', 'crossenv', 'the copy'], dev: ['laptop', 'You', 'type the name'], real: ['shop', 'cross-env', 'the real one'] },
    invented: { foe: ['foe', 'Attacker', 'waits for a free name'], npm: ['shop', 'npm', 'where code is shared'], dev: ['laptop', 'You', 'follow the advice'], ai: ['robot', 'AI assistant', 'made up the name'] },
    stranger: { foe: ['foe', 'Stranger', 'offers to help'], author: ['person', 'Author', 'has no time left'], pkg: ['shop', 'event-stream', 'the known package'], app: ['wallet', 'Wallet app', 'uses the package'], users: ['people', 'Wallet owners', 'keep Bitcoin in it'] },
    interview: { foe: ['foe', 'Fake recruiter', 'offers a job'], repo: ['folder', 'Test project', 'the job test'], dev: ['laptop', 'You', 'want the job'] },
    aitool: { foe: ['foe', 'Attacker', 'uses a known name'], npm: ['shop', 'npm', 'where code is shared'], ai: ['robot', 'AI assistant', 'sends your email'] },
    agent: { foe: ['foe', 'Attacker', 'changes a project'], repo: ['folder', 'A project', 'you open it'], ai: ['robot', 'AI assistant', 'reads its files'], dev: ['laptop', 'Your computer', 'runs programs'], keys: ['key', 'Your passwords', 'saved on it'] },
    invisible: { foe: ['foe', 'Attacker', 'sends a change'], rev: ['person', 'Reviewer', 'checks the change'], code: ['folder', 'Program code', 'gets the change'], dev: ['laptop', 'Your computer', 'runs the code'], keys: ['key', 'Your passwords', 'saved on it'] },
  }
  const PT = {
    Attacker: 'Atacante', 'wants to reach millions': 'quer chegar a milhões', Author: 'Autor', 'writes chalk and debug': 'escreve o chalk e o debug', 'where code is shared': 'onde se partilha código',
    Developer: 'Programador', 'builds a website': 'faz um site', Website: 'Site', 'used by visitors': 'usado por visitantes', 'starts it once': 'só o lança uma vez', 'Developer A': 'Programador A', 'also publishes': 'também publica',
    'Public page': 'Página pública', 'anyone can read it': 'qualquer um a lê', 'Developer B': 'Programador B', 'the next one': 'o seguinte', 'took over an account': 'roubou uma conta', 'Your computer': 'O teu computador', 'installs a package': 'instala um pacote',
    'Your passwords': 'As tuas passwords', 'saved on it': 'guardadas nele', 'owns the copy': 'é dono da cópia', 'the copy': 'a cópia', You: 'Tu', 'type the name': 'escreves o nome', 'the real one': 'o verdadeiro',
    'waits for a free name': 'espera um nome livre', 'follow the advice': 'segues o conselho', 'AI assistant': 'Assistente de IA', 'made up the name': 'inventou o nome', Stranger: 'Desconhecido', 'offers to help': 'oferece ajuda',
    'has no time left': 'já não tem tempo', 'the known package': 'o pacote conhecido', 'Wallet app': 'App de carteira', 'uses the package': 'usa o pacote', 'Wallet owners': 'Donos das carteiras', 'keep Bitcoin in it': 'têm lá Bitcoin',
    'Fake recruiter': 'Falso recrutador', 'offers a job': 'oferece emprego', 'Test project': 'Projeto de teste', 'the job test': 'o teste do emprego', 'want the job': 'queres o emprego', 'uses a known name': 'usa um nome conhecido', 'sends your email': 'envia o teu email',
    'changes a project': 'altera um projeto', 'A project': 'Um projeto', 'you open it': 'tu abres', 'reads its files': 'lê os ficheiros', 'runs programs': 'corre programas', 'sends a change': 'envia uma alteração', Reviewer: 'Revisor', 'checks the change': 'verifica a alteração',
    'Program code': 'Código', 'gets the change': 'recebe a alteração', 'runs the code': 'corre o código',
    'Without depguard': 'Sem depguard', 'With depguard': 'Com depguard', Compare: 'Comparar', Step: 'Passo', Back: 'Anterior', 'Next step': 'Passo seguinte', 'Now with depguard': 'Agora com depguard', 'Start again': 'Recomeçar',
    'Does not happen': 'Não acontece', 'Only if you go on': 'Só se continuares', 'This attack stops here': 'Este ataque fica aqui', 'You see it before it runs': 'Vês antes de correr',
    Copied: 'Copiado', 'Copy command': 'Copiar comando', 'Select and copy': 'Seleciona e copia',
  }
  const say = (node, text) => node.closest('[lang]').lang.startsWith('pt') && PT[text] || text
  const make = (tag, cls, parent, text) => {
    const n = document.createElement(tag)
    if (cls) n.className = cls
    if (text) n.textContent = text
    parent?.append(n)
    return n
  }
  const button = (parent, text, cls) => { const b = make('button', cls, parent, text); b.type = 'button'; return b }

  function player(root) {
    const scene = SCENES[root.dataset.scene], ids = Object.keys(scene), list = root.querySelector('ol')
    const steps = [...list.querySelectorAll('li:not(.guard)')], guard = list.querySelector('.guard')
    const { kind } = guard.dataset, meet = guard.dataset.at - 1
    let on = false, at = 0

    const bar = make('div', 'sw')
    bar.setAttribute('role', 'group')
    bar.setAttribute('aria-label', say(root, 'Compare'))
    const sides = ['Without depguard', 'With depguard'].map(t => button(bar, say(root, t)))
    const mark = () => { const i = make('img'); i.src = '/mark.svg'; i.alt = ''; return i }
    sides[1].prepend(mark())

    const board = make('div', 'board'), map = make('div', `map ${kind}`, board), side = make('div', 'side', board)
    map.style.setProperty('--n', ids.length)
    const wall = make('div', 'wall', map)
    make('b', '', wall, say(root, kind === 'warn' ? 'You see it before it runs' : 'This attack stops here'))
    const rails = make('div', 'rails', map), lanes = make('div', 'lanes', map), rows = make('div', 'rows', map)
    make('span', '', lanes)
    const rail = {}
    for (const id of ids) {
      const [icon, name, who] = scene[id], lane = make('span', '', lanes)
      lane.innerHTML = `<svg viewBox="-20 -20 40 40" aria-hidden="true"><path d="${ICONS[icon]}"/></svg>`
      make('b', '', lane, say(root, name)); make('small', '', lane, say(root, who))
      rail[id] = make('i', '', rails)
    }
    const walled = kind !== 'after'
    if (walled) {
      const edge = Math.max(...steps[meet].dataset.flow.split('>').map(x => ids.indexOf(x)))
      wall.style.setProperty('--edge', edge / ids.length)
      ids.slice(edge).forEach(id => lanes.children[ids.indexOf(id) + 1].classList.add('kept'))
    }
    root.prepend(bar); list.before(board); side.append(list)
    list.setAttribute('aria-live', 'polite')
    const ctl = make('div', 'ctl', side), back = button(ctl, say(root, 'Back')), next = button(ctl, '', 'go')

    // With depguard the story ends where depguard comes in.
    const end = () => on ? meet : steps.length - 1
    const item = i => on && i === meet ? guard : steps[i]
    function drawRows() {
      rows.textContent = ''
      const total = on && !walled ? meet + 1 : steps.length
      for (let i = 0; i < total; i++) {
        const li = item(i), b = button(rows, '', 'msg'), met = li === guard, gone = on && walled && i > meet
        const time = make('span', 'num', b, String(i + 1))
        time.setAttribute('aria-label', `${say(root, 'Step')} ${i + 1}`)
        if (li.dataset.when) make('small', '', time, li.dataset.when)
        if (met && !walled) {
          const late = make('span', 'late', b); late.append(mark()); make('b', '', late, li.dataset.say); make('em', '', late, li.dataset.tech)
        } else {
          const [from, to] = (met ? steps[i] : li).dataset.flow.split('>').map(x => ids.indexOf(x))
          const a = make('span', `arr ${to > from ? 'r' : 'l'}`, b), n = Math.abs(from - to) + 1
          a.style.cssText = `grid-column: ${Math.min(from, to) + 2} / span ${n}; --s: ${n}`
          if (met) a.classList.add('met'); if (gone) a.classList.add('gone'); if ('calm' in li.dataset) a.classList.add('calm')
          make('span', '', make('b', '', a), gone ? say(root, kind === 'warn' ? 'Only if you go on' : 'Does not happen') : li.dataset.say)
          if (li.dataset.tech && !gone) make('span', '', make('em', '', a), li.dataset.tech)
          if (met) a.append(mark())
        }
        b.disabled = gone
        b.addEventListener('click', () => go(i))
      }
    }
    function go(i) {
      at = i
      const li = item(i)
      ;[...steps, guard].forEach(x => x.classList.toggle('on', x === li))
      // Hidden steps do not count, so start the numbering at the current one.
      list.style.counterReset = `s ${i}`
      ;[...rows.children].forEach((r, k) => {
        if (k === i) r.setAttribute('aria-current', 'step'); else r.removeAttribute('aria-current')
        r.classList.toggle('later', k > i && !r.disabled)
      })
      map.style.setProperty('--head', `${lanes.offsetHeight}px`)
      ids.forEach(id => rail[id].classList.remove('hit'))
      steps.slice(0, on ? meet : i + 1).forEach((s, k) => (s.dataset.hit || '').split(',').filter(Boolean).forEach(id => {
        if (rail[id].classList.contains('hit')) return
        const r = rows.children[k]
        rail[id].classList.add('hit')
        rail[id].style.setProperty('--from', `${r.offsetTop + r.offsetHeight * parseFloat(getComputedStyle(r).getPropertyValue('--y')) / 100}px`)
      }))
      back.disabled = i === 0
      next.textContent = say(root, i < end() ? 'Next step' : on ? 'Start again' : 'Now with depguard')
    }
    function set(value, i) {
      on = value
      root.classList.toggle('with', on)
      sides.forEach((b, k) => b.setAttribute('aria-pressed', String(on === Boolean(k))))
      drawRows()
      go(i)
    }
    sides.forEach((b, k) => b.addEventListener('click', () => set(Boolean(k), k ? meet : Math.min(at, steps.length - 1))))
    back.addEventListener('click', () => { go(at - 1); if (back.disabled) next.focus({ preventScroll: true }) })
    next.addEventListener('click', () => { if (at < end()) go(at + 1); else if (on) set(false, 0); else set(true, meet) })
    set(false, 0)
    // The red lines are measured, so measure again when the size changes or a hidden tab opens.
    new ResizeObserver(() => go(at)).observe(map)
  }

  document.querySelectorAll('.player').forEach(player)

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
