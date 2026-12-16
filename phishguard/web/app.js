'use strict';
const $ = (id) => document.getElementById(id);
const all = (s) => Array.from(document.querySelectorAll(s));
const paths = {
  network: 'M9 3h6v6H9zM12 9v4M5 17v-4h14v4M2 17h6v5H2zM16 17h6v5h-6z',
  scan: 'M8 3H5a2 2 0 0 0-2 2v3m13-5h3a2 2 0 0 1 2 2v3M3 16v3a2 2 0 0 0 2 2h3m8 0h3a2 2 0 0 0 2-2v-3M3 12h18',
  history: 'M3 4v6h6M3 10a9 9 0 1 1 1 7M12 7v5l3 2',
  book: 'M12 6C9 4 5 4 2 5v14q5-2 10 0 5-2 10 0V5q-5-2-10 1v13',
  moon: 'M21 13a9 9 0 1 1-10-10 7 7 0 0 0 10 10Z',
  sun: 'M16 12a4 4 0 1 1-8 0 4 4 0 0 1 8 0M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1.4 1.4m11.2 11.2L19 19M19 5l-1.4 1.4M5 19l1.4-1.4',
  help: 'M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0M9 9a3 3 0 0 1 6 0c0 3-3 2-3 5m0 3h.01',
  sliders:
    'M3 6h4m4 0h10M3 12h11m4 0h3M3 18h6m4 0h8M11 6a2 2 0 1 1-4 0 2 2 0 1 1 4 0m7 6a2 2 0 1 1-4 0 2 2 0 1 1 4 0m-5 6a2 2 0 1 1-4 0 2 2 0 1 1 4 0',
  bars: 'M5 19v-4m5 4v-8m5 8V7m5 12V3',
  sparkle: 'M10 4q1 8 8 8-7 1-8 9-1-8-8-9 7 0 8-8m8-2v6m-3-3h6m-2 11v5m-2.5-2.5h5',
  link: 'M10 13a4 4 0 0 0 6 0l4-4a4.2 4.2 0 0 0-6-6l-2 2m2 6a4 4 0 0 0-6 0l-4 4a4.2 4.2 0 0 0 6 6l2-2',
  message: 'M21 11.5a9 9 0 0 1-13 8L3 21l1.5-5a9 9 0 1 1 16.5-4.5Z',
  mail: 'M4 5h16q2 0 2 2v11q0 2-2 2H4q-2 0-2-2V7q0-2 2-2M3 7l9 6 9-6',
  layers: 'm12 3 10 5-10 5L2 8Zm-10 9 10 5 10-5M2 16l10 5 10-5',
  paste: 'M8 5H6q-2 0-2 2v13q0 2 2 2h12q2 0 2-2V7q0-2-2-2h-2M9 3h6v4H9Z',
  upload: 'M12 16V3M7 8l5-5 5 5M4 15v4q0 2 2 2h12q2 0 2-2v-4',
  download: 'M12 3v13m-5-5 5 5 5-5M4 16v3q0 2 2 2h12q2 0 2-2v-3',
  lock: 'M6 10h12q2 0 2 2v7q0 2-2 2H6q-2 0-2-2v-7q0-2 2-2M7 10V7a5 5 0 0 1 10 0v3m-5 5v2',
  activity: 'M2 12h5l4-9 4 18 3-9h4',
  arrow: 'M4 12h16m-6-6 6 6-6 6',
  arrowUp: 'M5 19 19 5M6 5h13v13',
  x: 'M6 6l12 12M18 6 6 18',
  info: 'M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0M12 11v6m0-10v.2',
  trash: 'M3 6h18m-15 0 1 15h10l1-15M9 6V3h6v3m-5 4v7m4-7v7',
  print: 'M6 9V3h12v6M6 18H3V9h18v9h-3M6 14h12v7H6Z',
  alert: 'M12 3 2 21h20ZM12 10v4m0 3h.01',
  check: 'm4 12 5 5L20 6',
};
const node = (tag, cls = '', text = '') => {
  const e = document.createElement(tag);
  e.className = cls;
  e.textContent = text;
  return e;
};
function svg(tag, attrs) {
  const e = document.createElementNS('http://www.w3.org/2000/svg', tag);
  for (const [name, val] of Object.entries(attrs)) e.setAttribute(name, val);
  return e;
}
function icon(id) {
  const i = node('i'),
    s = svg('svg', {
      viewBox: '0 0 24 24',
      fill: 'none',
      stroke: 'currentColor',
      'stroke-width': id === 'bars' ? 2.8 : 1.8,
      'stroke-linecap': 'round',
      'stroke-linejoin': 'round',
      'aria-hidden': true,
    });
  s.append(svg('path', { d: paths[id] }));
  i.append(s);
  return i;
}
all('i[data-icon]').forEach((n) => n.replaceWith(icon(n.dataset.icon)));
function button(label, cls, action, symbol) {
  const b = node('button', cls, label);
  if (symbol) b.prepend(icon(symbol));
  b.onclick = action;
  return b;
}
const lesson = window.PHISHGUARD_LESSON;
const browser = window.PhishBrowser;
let labId = '',
  walk = 'bfs',
  step = 0;
function waiting(on) {
  $('preparing').hidden = !on || !browser;
  all(
    '[data-sample],#more,[data-profile],#sensitivityInfo,#scoreHelp,#guide,#labView button,#labSelect',
  ).forEach((b) => (b.disabled = on));
}
waiting(true);
let examples = [];
const placeholders = {
  auto: 'Paste a link, message, or email here…',
  url: 'Paste one URL, such as https://example.test…',
  message: 'Paste a text, WhatsApp, or social message…',
  email: 'Paste an email with headers or import an .eml file…',
  batch: 'One link or short message per line, up to 100 entries…',
};
const names = { URL: 'URL', MESSAGE: 'Message', EMAIL: 'Email' };
let config,
  kind = 'auto',
  sensitivity = 'high',
  busy = false,
  run = 0,
  records = [],
  current = null,
  serial = 0;
const text = $('text'),
  modal = $('modal'),
  body = $('body');
function showError(msg = '') {
  $('error').textContent = msg;
  $('error').hidden = !msg;
}
function show(page) {
  if (!['scanner', 'lab', 'rules', 'history'].includes(page)) page = 'scanner';
  all('.page').forEach((el) => (el.hidden = el.id !== page));
  all('[data-page]').forEach((el) => {
    if (el.dataset.page === page) el.setAttribute('aria-current', 'page');
    else el.removeAttribute('aria-current');
  });
  if (page === 'lab' && config) renderLab();
  if (page === 'history') renderHistory();
  if (page === 'rules' && config) renderRules();
  window.scrollTo(0, 0);
}
window.addEventListener('hashchange', () => show(location.hash.slice(1)));
function popup(title, ...items) {
  $('mt').textContent = title;
  body.replaceChildren(...items);
  if (!modal.open) modal.showModal();
  modal.scrollTop = 0;
  $('close').focus();
}
$('close').onclick = () => modal.close();
modal.addEventListener('click', (event) => {
  const box = modal.getBoundingClientRect();
  if (
    event.target === modal &&
    (event.clientX < box.left ||
      event.clientX > box.right ||
      event.clientY < box.top ||
      event.clientY > box.bottom)
  )
    modal.close();
});
modal.onclose = () => body.replaceChildren();
$('theme').onclick = () => {
  const dark = document.documentElement.classList.toggle('dark');
  $('theme').replaceChildren(icon(dark ? 'sun' : 'moon'));
  $('theme').setAttribute('aria-label', 'Switch to ' + (dark ? 'light' : 'dark') + ' theme');
};
function info(title, content) {
  popup(title, ...content.flatMap(([label, note]) => [node('h3', '', label), node('p', '', note)]));
}
function scoring() {
  if (!config) return;
  const [a, b, c] = config.thresholds;
  info('How scoring works', [
    [
      'A screening score, not a probability',
      'PhishGuard adds points for distinct warning signs. Each rule counts once. Keywords contribute up to ' +
        config.cap +
        ' points. The final score is capped at 100.',
    ],
    [
      'Risk levels',
      'Low  0–' +
        a +
        '    ·    Medium  ' +
        (a + 1) +
        '–' +
        b +
        '\nHigh  ' +
        (b + 1) +
        '–' +
        c +
        '    ·    Critical  ' +
        (c + 1) +
        '–100',
    ],
    [
      'Standard or High',
      'Both use the same scoring bands. High adds contextual checks like a family member switching numbers and urgent prompts with links. It may flag ordinary messages. Switch profiles after a scan to compare.',
    ],
    [
      'Local data',
      config.phrases +
        ' phrases, ' +
        config.trusted +
        ' reference domains and ' +
        config.watchlist +
        ' watchlist entries. The bundled watchlist is synthetic. The project owner can edit the data folder before building the app.',
    ],
    [
      'Limits',
      'A low score cannot certify safety. A high score can reflect personal safety concerns or a false alarm. PhishGuard never visits a site or verifies a person.',
    ],
  ]);
}
$('sensitivityInfo').onclick = $('scoreHelp').onclick = $('guide').onclick = scoring;
$('privacy').onclick = () =>
  info('Local mode', [
    [
      'Only this computer',
      browser
        ? 'Python runs inside this tab using Pyodide. The website downloads the engine and its rule files. Scans stay inside a browser worker. The host can see web requests for site assets.'
        : 'This browser passes input to a Python process on 127.0.0.1. PhishGuard makes no external requests, follows no links and opens no attachments.',
    ],
    [
      'You control the record',
      'The dashboard holds up to 100 reports in tab memory. The history omits original messages, URLs and domains. The current report can display domains until you clear the editor. Refresh the page to reset. The terminal has its own file-based history.',
    ],
    [
      'Share with care',
      'Exported reports include rules, scores and advice. Even these may reveal sensitive context. Avoid pasting real passwords, codes and personal data.',
    ],
  ]);
$('help').onclick = () =>
  info('Quick guide', [
    [
      '1. Add a sample',
      'Paste text or drop a UTF-8 .txt or .eml file in the editor. Auto-detect identifies a single URL, message or email. Use Batch for multiple entries.',
    ],
    [
      '2. Scan',
      'Select Scan now or press Ctrl + Enter (⌘ + Enter on Mac). Try an example to see a scan with synthetic data.',
    ],
    [
      '3. Review the evidence',
      'Open the report to see the warning signs and their weights. A report may combine phishing indicators with personal safety warnings. Use History to revisit this session.',
    ],
    [
      '4. Verify independently',
      'Do not act on a suspicious request. Use a contact method you already know. For an immediate threat, seek local emergency help.',
    ],
    [
      'Coverage',
      'Email checks inspect text, selected headers, HTML links and filenames. No attachment contents, images, QR codes, DNS, signatures or live reputation checks. Some Urdu and Roman Urdu requests are recognized.',
    ],
  ]);
function reset() {
  run++;
  busy = false;
  current = null;
  $('out').hidden = true;
  $('out').replaceChildren();
  document.querySelector('.waiting').hidden = false;
  $('result').removeAttribute('aria-busy');
  $('cta').textContent = lesson ? 'Choose example' : kind === 'batch' ? 'Scan batch' : 'Scan now';
  $('scan').disabled = !config;
  $('live').textContent = '';
  showError();
}
function changed() {
  reset();
  const len = Array.from(text.value).length;
  const max = kind === 'url' ? 10000 : kind === 'message' ? config?.maxMessage : config?.maxMail;
  $('count').textContent = len.toLocaleString() + (len === 1 ? ' character' : ' characters');
  $('count').classList.toggle('over', len > max);
  $('clear').hidden = !len;
}
function setKind(k) {
  kind = k;
  all('[data-kind]').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.kind === k)));
  text.placeholder = lesson ? 'Choose a practice case to see its report…' : placeholders[k];
  changed();
}
function profile(p) {
  sensitivity = p;
  all('[data-profile]').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.profile === p)));
}
all('[data-kind]').forEach(
  (b) =>
    (b.onclick = () => {
      if (lesson) {
        const k = b.dataset.kind;
        if (k === 'auto') {
          $('more').click();
          return;
        }
        tryExample(examples.findIndex((e) => e[2] === k));
        return;
      }
      if (kind !== b.dataset.kind) setKind(b.dataset.kind);
      text.focus();
    }),
);
all('[data-profile]').forEach(
  (b) =>
    (b.onclick = () => {
      if (sensitivity === b.dataset.profile) return;
      const rescan = !!current || busy;
      profile(b.dataset.profile);
      reset();
      if (rescan) scan(false);
    }),
);
text.oninput = changed;
$('clear').onclick = () => {
  text.value = '';
  changed();
  text.focus();
};
$('paste').onclick = async () => {
  try {
    const str = await navigator.clipboard.readText();
    if (!str) {
      showError('The clipboard has no text.');
      return;
    }
    text.setRangeText(str, text.selectionStart, text.selectionEnd, 'end');
    changed();
    text.focus();
  } catch {
    showError('Paste directly into the box with Ctrl + V or ⌘ + V.');
    text.focus();
  }
};
$('openFile').onclick = () => $('file').click();
async function readFile(file) {
  if (lesson || !file) return;
  if (file.size > 256000 || !/\.(txt|eml)$/i.test(file.name)) {
    showError('Choose a UTF-8 .txt or .eml file up to 256 KB.');
    return;
  }
  try {
    const input = new TextDecoder('utf-8', { fatal: true }).decode(await file.arrayBuffer());
    if (input.includes('\x00')) throw Error();
    text.value = input;
    setKind(/\.eml$/i.test(file.name) ? 'email' : kind);
    text.focus();
  } catch {
    showError('Could not read that file. Use UTF-8 text or paste the email body.');
  }
}
$('file').onchange = (e) => {
  readFile(e.target.files[0]);
  e.target.value = '';
};
for (const event of ['dragover', 'drop']) window.addEventListener(event, (e) => e.preventDefault());
$('editor').ondragover = () => $('editor').classList.add('drag');
$('editor').ondragleave = () => $('editor').classList.remove('drag');
$('editor').ondrop = (e) => {
  $('editor').classList.remove('drag');
  readFile(e.dataTransfer.files[0]);
};
function tryExample(n) {
  modal.close();
  const [, , k, input] = examples[n];
  text.value = input;
  setKind(k);
  scan(true);
}
all('[data-sample]').forEach((b) => (b.onclick = () => tryExample(Number(b.dataset.sample))));
function row(title, detail, action) {
  const r = button('', 'row', action),
    s = node('span');
  s.append(node('strong', '', title), node('small', '', detail));
  r.append(s, icon('arrow'));
  return r;
}
$('more').onclick = () =>
  popup('Practice examples', ...examples.map(([a, b], i) => row(a, b, () => tryExample(i))));
function title(i) {
  return config.rules[i.id]?.title || i.id.replaceAll('_', ' ');
}
function risk(level) {
  return level.charAt(0) + level.slice(1).toLowerCase() + ' risk';
}
function badge(r) {
  return node('span', 'badge ' + r.level, risk(r.level) + ' · ' + r.score);
}
function summary(r) {
  const el = node('div', 'scoreArea ' + r.level),
    ring = node('div', 'ring'),
    s = svg('svg', { viewBox: '0 0 110 110', 'aria-hidden': 'true' });
  for (const [color, num] of [
    ['var(--line)', 100],
    ['var(--risk)', r.score],
  ])
    if (num > 0)
      s.append(
        svg('circle', {
          cx: 55,
          cy: 55,
          r: 48,
          pathLength: 100,
          'stroke-width': 9,
          'stroke-dasharray': num + ' 100',
          stroke: color,
          fill: 'none',
          'stroke-linecap': 'round',
        }),
      );
  const n = node('strong', '', String(r.score));
  n.append(node('small', '', '/ 100'));
  ring.append(s, n);
  const side = node('div');
  side.append(
    node('h3', '', risk(r.level)),
    node(
      'p',
      '',
      names[r.type] + ' · ' + r.indicators.length + ' signal' + (r.indicators.length === 1 ? '' : 's'),
    ),
    node('small', '', r.sensitivity === 'high' ? 'High sensitivity' : 'Standard sensitivity'),
  );
  el.append(ring, side);
  return el;
}
function ruleLine(id, points, group = false) {
  const rule = config.rules[id] || { title: id, description: 'Custom rule', group: 'Custom' };
  const item = node('div', 'row'),
    s = node('span');
  if (group) s.append(node('div', 'group', rule.group + (rule.extra ? ' · High sensitivity only' : '')));
  s.append(node('strong', '', rule.title), node('small', '', rule.description));
  item.append(s, node('b', 'tag', '+' + points));
  return item;
}
function save(value, name) {
  const anchor = node('a'),
    url = URL.createObjectURL(
      new Blob(
        [
          JSON.stringify(
            { version: config.version, thresholds: config.thresholds, records: value },
            null,
            2,
          ),
        ],
        { type: 'application/json' },
      ),
    );
  anchor.download = 'phishguard-' + name + '.json';
  anchor.href = url;
  anchor.click();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}
function shareable(r) {
  const { domains, brand, distance, ...safe } = r;
  return {
    ...safe,
    samplePreview: !!lesson,
    indicators: r.indicators.map((i) => ({ ...i, title: title(i) })),
  };
}
function report(r) {
  const box = node('div', 'report ' + r.level);
  box.append(summary(r), node('div', 'advice', r.recommendation));
  if (r.domains?.length) {
    box.append(node('h3', '', 'Observed domains'));
    for (const d of r.domains) box.append(node('code', 'domain', d.replaceAll('.', '[.]')));
    if (r.brand)
      box.append(
        node(
          'p',
          '',
          'Possible reference domain — ' +
            r.brand.replaceAll('.', '[.]') +
            (r.distance !== null ? ' · Edit distance ' + r.distance : ''),
        ),
      );
  }
  box.append(node('h3', '', 'Score breakdown'));
  if (!r.indicators.length)
    box.append(
      node('p', '', 'No matching signals. Unexpected requests still deserve an independent check.'),
    );
  for (const i of r.indicators) box.append(ruleLine(i.id, i.weight));
  const total = r.indicators.reduce((n, i) => n + i.weight, 0);
  box.append(node('h3', '', total > 100 ? total + ' points · capped at 100' : total + ' of 100 points'));
  box.append(
    node(
      'p',
      '',
      r.links +
        ' link(s) inspected · ' +
        new Date(r.time).toLocaleString() +
        '\nThis score is a rule-based estimate. It cannot prove a message is safe or malicious.',
    ),
  );
  const buttons = node('div', 'buttonRow');
  buttons.append(
    button('Save JSON', 'primary', () => save([shareable(r)], 'report-' + r.id), 'download'),
    button('Print / PDF', 'mini', () => window.print(), 'print'),
    button(
      'DSA Lab',
      'mini',
      () => {
        modal.close();
        openLab(r.id);
      },
      'network',
    ),
  );
  box.append(buttons);
  if (r.domains?.length)
    box.append(
      node('small', 'printHint', 'JSON omits domains. Printed reports include the domains shown above.'),
    );
  popup('PhishGuard · Report #' + r.id, box);
}
function single(r) {
  const panel = $('out');
  panel.className = r.level;
  const head = node('div', 'top'),
    heading = node('h2', '', 'Risk analysis');
  heading.prepend(icon('activity'));
  head.append(
    heading,
    button('DSA Lab', 'quiet teal', () => openLab(r.id), 'network'),
  );
  const items = node('div');
  for (const i of r.indicators.slice(0, 2)) {
    const line = node('div', 'pair');
    line.append(icon('alert'), node('span', '', title(i)), node('b', '', '+' + i.weight));
    items.append(line);
  }
  const btn = node('div', 'fill');
  const op = button('View full report', 'primary', () => report(r));
  op.append(icon('arrow'));
  btn.append(op);
  panel.replaceChildren(head, summary(r), node('div', 'advice', r.recommendation));
  if (items.children.length) panel.append(items);
  panel.append(btn);
}
function batch(data) {
  const panel = $('out');
  panel.className = '';
  const list = node('div', 'listing');
  for (const r of data.results) {
    const el = row('Line ' + r.line, names[r.type], () => report(r));
    el.insertBefore(badge(r), el.lastChild);
    list.append(el);
  }
  panel.replaceChildren(
    node('h2', '', data.results.length + ' scanned'),
    node(
      'small',
      '',
      'Highest scores first · ' + data.skipped + ' skipped · ' + data.errors.length + ' rejected',
    ),
    list,
  );
  if (data.errors.length) panel.append(node('small', '', 'Rejected lines — ' + data.errors.join(', ')));
  panel.append(
    button(
      'Export batch',
      'primary',
      () => save(data.results.map(shareable), 'report-batch'),
      'download',
    ),
  );
}
async function scan(scroll = true) {
  if (busy || !config) return;
  if (lesson && scroll && !busy && current) {
    $('more').click();
    return;
  }
  if (lesson && !text.value.trim()) {
    $('more').click();
    return;
  }
  if (!text.value.trim()) {
    showError('Paste an item or choose an example to start.');
    text.focus();
    return;
  }
  const token = ++run;
  busy = true;
  showError();
  $('scan').disabled = true;
  $('result').setAttribute('aria-busy', 'true');
  $('cta').textContent = 'Scanning…';
  try {
    let data;
    if (lesson) {
      const n = examples.findIndex((e) => e[3] === text.value && e[2] === kind);
      if (n < 0) {
        $('more').click();
        return;
      }
      data = JSON.parse(JSON.stringify(lesson.results[sensitivity][n]));
    } else if (browser) {
      data = await browser.scan({ text: text.value, kind, sensitivity });
      if (token !== run) return;
      if (data.error) {
        showError(data.error);
        return;
      }
    } else {
      const response = await fetch('/scan', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-PhishGuard': document.querySelector('meta[name=session]').content,
        },
        body: JSON.stringify({ text: text.value, kind, sensitivity }),
      });
      data = await response.json();
      if (token !== run) return;
      if (!response.ok) {
        showError(data.error || 'Unable to complete this scan.');
        return;
      }
    }
    const time = new Date().toISOString();
    for (const item of data.results) Object.assign(item, { time, sensitivity, id: ++serial });
    records = [...data.results.map(shareable).reverse(), ...records].slice(0, 100);
    current = data;
    document.querySelector('.waiting').hidden = true;
    $('out').hidden = false;
    const first = data.results[0];
    labId = String(first.id);
    step = 0;
    if (!$('lab').hidden) renderLab();
    if (kind === 'batch') batch(data);
    else single(first);
    $('live').textContent =
      data.results.length + ' scanned. ' + risk(first.level) + ', ' + first.score + ' of 100.';
    if (!$('history').hidden) renderHistory();
    if (
      scroll &&
      ($('result').getBoundingClientRect().bottom > innerHeight ||
        $('result').getBoundingClientRect().top < 0) &&
      $('scanner').hidden === false
    )
      $('result').scrollIntoView({ block: 'nearest' });
  } catch (err) {
    if (token === run)
      showError(
        browser
          ? 'Could not run the browser scanner. Reload and try again.'
          : 'Scanner unavailable. Check that the Python window is open, then reload this page.',
      );
  } finally {
    if (token === run) {
      busy = false;
      $('scan').disabled = false;
      $('result').removeAttribute('aria-busy');
      $('cta').textContent = kind === 'batch' ? 'Scan batch' : 'Scan now';
    }
  }
}
$('scan').onclick = () => scan();
document.addEventListener('keydown', (e) => {
  if (!modal.open && !$('scanner').hidden && e.key === 'Enter' && (e.ctrlKey || e.metaKey)) {
    e.preventDefault();
    scan();
  }
});
function renderHistory() {
  const parent = $('records');
  parent.replaceChildren();
  const filtered = records.filter((r) => !$('level').value || r.level === $('level').value);
  $('total').textContent = records.length
    ? filtered.length + ' of ' + records.length + ' scans'
    : 'No scans yet';
  $('exportAll').disabled = $('clearAll').disabled = !records.length;
  if (!filtered.length) {
    const empty = node('div', 'empty');
    empty.append(
      icon('history'),
      node('p', '', records.length ? 'No matching scans.' : 'Run your first check to see a report here.'),
      button('Open scanner', 'mini', () => (location.hash = 'scanner'), 'scan'),
    );
    parent.append(empty);
  }
  for (const r of filtered) {
    const item = row(
      '#' + r.id + ' · ' + names[r.type] + (r.line ? ' · Line ' + r.line : ''),
      new Date(r.time).toLocaleTimeString() +
        ' · ' +
        (r.indicators.length ? title(r.indicators[0]) : 'No matching signals'),
      () => report(r),
    );
    item.insertBefore(badge(r), item.lastChild);
    parent.append(item);
  }
}
$('clearAll').onclick = () => {
  const btns = node('div', 'buttonRow');
  btns.append(
    button('Clear history', 'primary', () => {
      records = [];
      labId = '';
      step = 0;
      renderLab();
      $('level').value = '';
      reset();
      text.value = '';
      changed();
      renderHistory();
      modal.close();
    }),
    button('Cancel', 'mini', () => modal.close()),
  );
  popup(
    'Clear this session?',
    node(
      'p',
      '',
      'This also removes the current scan and editor text. Files you already exported will stay on disk.',
    ),
    btns,
  );
};
$('exportAll').onclick = () => save(records, 'session');
$('level').onchange = renderHistory;
function renderRules() {
  const parent = $('ruleList');
  parent.replaceChildren();
  const keyword = $('search').value.toLowerCase().trim(),
    group = $('group').value;
  for (const [id, r] of Object.entries(config.rules)) {
    if (group && group !== r.group) continue;
    if (![r.title, r.description, id].join(' ').toLowerCase().includes(keyword)) continue;
    parent.append(ruleLine(id, r.weight, true));
  }
  $('rulecount').textContent = parent.children.length + ' rules';
  if (!parent.children.length)
    parent.append(node('p', 'empty', 'No matching rules. Try a different word or category.'));
}
$('group').onchange = $('search').oninput = () => {
  if (config) renderRules();
};
async function init() {
  try {
    if (lesson) {
      config = lesson.config;
      document.title = 'PhishGuard · Classroom preview';
      text.readOnly = true;
      text.placeholder = 'Choose an example to see a precomputed scan…';
      $('paste').hidden = $('openFile').hidden = true;
      $('privacy').querySelector('span').textContent = 'Sample mode';
      $('privacy').title = 'About this preview';
      $('privacy').setAttribute('aria-label', 'About this preview');
      $('help').onclick = $('privacy').onclick = () =>
        info('Classroom preview', [
          [
            'Ten practice cases',
            'This file replays reports generated by the Python scanner for both sensitivity settings. No custom input is processed here.',
          ],
          [
            'Scan your own content',
            'Extract the complete project. Start run_dashboard.bat on Windows or run python main.py gui from the project directory.',
          ],
          [
            'Compare two policies',
            'Choose Family message from All examples. Switch between Standard and High and compare the reports.',
          ],
        ]);
      document.querySelector('#scanner .intro p').textContent =
        'Classroom preview · Explore sample reports. Use the Python app for your own scans.';
      document.querySelector('.actions .muted').replaceChildren(icon('book'), 'Sample cases only');
      document.querySelector('kbd').hidden = true;
      $('editor').ondrop = null;
    } else if (browser) {
      config = await browser.ready;
    } else {
      const r = await fetch('/config');
      if (!r.ok) throw Error();
      config = await r.json();
    }
    waiting(false);
    examples = config.samples;
    profile(config.sensitivity);
    $('version').textContent = 'v' + config.version;
    changed();
    show(location.hash.slice(1));
  } catch {
    $('preparing').hidden = true;
    $('offline').hidden = false;
  }
}
init();

// The node order comes from Python's Graph.bfs and Graph.dfs. The UI only
// replays it, showing which node the queue or stack will return next.
function openLab(id) {
  labId = String(id);
  step = 0;
  if (location.hash === '#lab') renderLab();
  else location.hash = 'lab';
}
$('labSelect').onchange = () => {
  labId = $('labSelect').value;
  step = 0;
  renderLab();
};
for (const algorithm of ['bfs', 'dfs']) {
  $(algorithm).onclick = () => {
    walk = algorithm;
    step = 0;
    renderLab();
  };
}
$('next').onclick = () => {
  step++;
  renderLab();
};
$('back').onclick = () => {
  step = Math.max(0, step - 1);
  renderLab();
};
$('restart').onclick = () => {
  step = 0;
  renderLab();
};
function renderLab() {
  if (!config) return;
  const currentReport = records.find((r) => String(r.id) === labId) || config.lab;
  if (!currentReport?.graph) return;
  const filter = $('labSelect');
  if (
    filter.options.length !== records.length + 1 ||
    filter.options[1]?.value !== String(records[0]?.id)
  ) {
    filter.replaceChildren(new Option('Example · Bank alert', ''));
    for (const r of records)
      filter.add(
        new Option('Scan #' + r.id + ' · ' + names[r.type] + ' · ' + r.score + '/100', String(r.id)),
      );
  }
  filter.value = currentReport.id ? String(currentReport.id) : '';
  const g = currentReport.graph,
    order = g[walk],
    queue = walk === 'bfs';
  step = Math.min(step, order.length - 1);
  const chosen = order[step],
    visited = order.slice(0, step + 1);
  const children = (i) => g.edges.filter(([a]) => a === i).map(([, b]) => b);
  const label = (i) => {
    const n = g.nodes[i];
    if (i === 0) return n.name + ' scan';
    if (n.kind === 'RULE') return title({ id: n.name });
    return n.name;
  };
  for (const algo of ['bfs', 'dfs']) $(algo).setAttribute('aria-pressed', String(algo === walk));
  $('algorithm').textContent = queue ? 'Breadth-first search' : 'Depth-first search';
  $('position').textContent = step + 1 + ' / ' + order.length;
  $('explain').textContent = queue
    ? 'A queue visits the closest nodes first. It finishes one level before moving to the next.'
    : 'A stack follows one branch as far as it can before returning to the next unexplored branch.';
  $('chosen').textContent = chosen + ' · ' + label(chosen);
  const n = g.nodes[chosen];
  $('stepText').textContent =
    chosen === 0
      ? 'Start at the scan. Its neighbors group related warning signs.'
      : n.kind === 'RULE'
        ? 'This rule contributed ' +
          n.weight +
          ' points before the overall cap. ' +
          (config.rules[n.name]?.description || '')
        : 'This category contains ' + children(chosen).length + ' displayed rule(s).';
  const frontier = [0];
  for (const index of visited) {
    frontier.shift();
    if (queue) frontier.push(...children(index));
    else frontier.unshift(...children(index));
  }
  $('queueTitle').textContent = queue ? 'Queue · front first' : 'Stack · top first';
  for (const [id, seq] of [
    ['frontier', frontier],
    ['visited', visited],
  ]) {
    const el = $(id);
    el.replaceChildren();
    for (const i of seq) {
      const chip = node('span', i === chosen ? 'hot' : '', String(i));
      chip.title = label(i);
      el.append(chip);
    }
    if (!seq.length) el.append(node('small', '', 'Empty'));
  }
  $('restart').disabled = $('back').disabled = step === 0;
  $('next').disabled = step === order.length - 1;
  const narrow = $('diagram').clientWidth < 585;
  const groups = children(0),
    points = [[narrow ? 19 : 85, 0]],
    spacing = narrow ? 43 : 54;
  let y = 36;
  for (const group of groups) {
    const leaves = children(group);
    points[group] = [narrow ? 102 : 268, y + ((leaves.length - 1) * spacing) / 2];
    for (const i of leaves) {
      points[i] = [narrow ? 254 : 530, y];
      y += spacing;
    }
    y += 9;
  }
  const height = Math.max(130, y - 29);
  points[0][1] = height / 2;
  const diagram = svg('svg', {
    viewBox: '0 0 ' + (narrow ? 340 : 696) + ' ' + height,
    role: 'img',
    'aria-label': 'Scan graph, ' + g.nodes.length + ' nodes. Visiting ' + label(chosen),
  });
  for (const [a, b] of g.edges) {
    const [ax, ay] = points[a],
      [bx, by] = points[b],
      middle = (ax + bx) / 2;
    diagram.append(
      svg('path', {
        d: 'M' + ax + ' ' + ay + ' C' + middle + ' ' + ay + ' ' + middle + ' ' + by + ' ' + bx + ' ' + by,
        class: visited.includes(b) ? 'used' : '',
      }),
    );
  }
  g.nodes.forEach((item, i) => {
    const [x, cy] = points[i],
      width = narrow
        ? i === 0
          ? 34
          : item.kind === 'GROUP'
            ? 95
            : 162
        : i === 0
          ? 148
          : item.kind === 'GROUP'
            ? 164
            : 302,
      left = x - width / 2;
    const box = svg('g', { class: chosen === i ? 'selected' : visited.includes(i) ? 'seen' : '' });
    box.append(
      svg('rect', { x: left, y: cy - (narrow ? 16 : 19), width, height: narrow ? 32 : 38, rx: 9 }),
    );
    const t = svg('text', { x: left + (narrow ? 6 : 11), y: cy + 5 });
    let name = i + '  ' + label(i);
    if (item.kind === 'RULE' && name.length > 31) name = name.slice(0, 30) + '…';
    if (narrow) {
      name = i === 0 ? ' 0' : i + ' ' + label(i).replace('Keyword · ', '');
      if (item.kind === 'RULE' && name.length > 17) name = name.slice(0, 16) + '…';
      if (item.kind === 'GROUP' && name.length > 12) name = name.slice(0, 11) + '…';
    }
    const tip = svg('title', {});
    tip.textContent = label(i);
    box.append(tip);
    t.textContent = name;
    box.append(t);
    if (item.kind === 'RULE') {
      const score = svg('text', { x: left + width - (narrow ? 5 : 10), y: cy + 5, 'text-anchor': 'end' });
      score.textContent = '+' + item.weight;
      box.append(score);
    }
    diagram.append(box);
  });
  $('graph').classList.toggle('narrow', narrow);
  $('graph').replaceChildren(diagram);
  $('graphNote').textContent =
    g.nodes.length +
    ' nodes · ' +
    g.edges.length +
    ' edges · O(V + E) traversal.' +
    (g.omitted
      ? ' Showing the 9 highest-weight rules.'
      : g.nodes.length === 1
        ? ' No matching rules. Try the bank alert example.'
        : ' Visit numbers correspond to node IDs.');
  if (!$('concepts').children.length) {
    const cards = [
      [
        'Trie',
        'Find keywords',
        config.trieNodes +
          ' trie nodes store the keyword list. Checking one word takes O(L) for L characters.',
      ],
      [
        'Hash table',
        'Check a domain',
        'The custom table hashes a name to a bucket. In a well-distributed table, lookup averages O(1) for bounded keys.',
      ],
      [
        'KMP & Rabin–Karp',
        'Match text',
        'KMP searches phrases in O(n + m). Rabin–Karp compares rolling hashes and verifies matching substrings.',
      ],
      [
        'Edit distance',
        'Spot look-alikes',
        'Levenshtein counts character edits between names. A pair of lengths m and n takes O(mn) time.',
      ],
      [
        'Custom set & merge sort',
        'Rank the evidence',
        'The set removes duplicate rule IDs. Stable merge sort orders k indicators by weight in O(k log k).',
      ],
      [
        'Max-heap',
        'Prioritize batches',
        'Heapify builds a queue in O(n). Each pop costs O(log n). Earlier input lines win ties.',
      ],
    ];
    for (const [algorithm, task, details] of cards) {
      const article = node('article', 'panel');
      article.append(node('div', 'group', algorithm), node('h3', '', task), node('p', '', details));
      $('concepts').append(article);
    }
  }
}

window.addEventListener('resize', () => {
  if (config && !$('lab').hidden) renderLab();
});
