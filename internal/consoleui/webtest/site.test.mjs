import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile, readdir, access } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const CONSOLE_CSS = path.join(ROOT, 'internal/consoleui/static/assets/css');
const SITE = path.join(ROOT, 'site');

test('shared design-system CSS is byte-identical in the console and the site', async () => {
  for (const name of ['tokens.css', 'base.css', 'components.css']) {
    const a = await readFile(path.join(CONSOLE_CSS, name), 'utf8');
    const b = await readFile(path.join(SITE, 'assets/css', name), 'utf8');
    assert.equal(b, a, `${name} drifted: copy internal/consoleui/static/assets/css/${name} to site/assets/css/`);
  }
});

test('the site ships the console’s own font files, and no others', async () => {
  const dir = path.join(SITE, 'assets/fonts');
  const names = (await readdir(dir)).sort();
  assert.deepEqual(names, ['b612-bold.woff2', 'b612-regular.woff2']);
  for (const name of names) assert.ok((await readFile(path.join(dir, name))).equals(await readFile(path.join(CONSOLE_CSS, '../fonts', name))), name);
  const base = await readFile(path.join(CONSOLE_CSS, 'base.css'), 'utf8');
  for (const [, ref] of base.matchAll(/url\("([^"]+)"\)/g)) await access(path.join(SITE, 'assets/css', ref));
});

// Walks a stylesheet into [selector, body, enclosing at-rules] triples. Small on purpose: the
// landing CSS has no strings with braces in them.
function cssRules(css) {
  const out = [];
  const stack = [];
  let buf = '';
  for (const ch of css.replace(/\/\*[\s\S]*?\*\//g, '')) {
    if (ch === '{') {
      stack.push(buf.trim());
      buf = '';
    } else if (ch === '}') {
      const head = stack.pop();
      if (head !== undefined && !head.startsWith('@') && buf.trim()) out.push([head, buf.trim(), stack.filter((s) => s.startsWith('@'))]);
      buf = '';
    } else if (ch === ';' && stack.length && !stack[stack.length - 1].startsWith('@')) {
      buf += ch;
    } else {
      buf += ch;
    }
  }
  return out;
}

test('landing images reserve their space and say what they show', async () => {
  const html = await readFile(path.join(SITE, 'index.html'), 'utf8');
  const imgs = [...html.matchAll(/<img\b[^>]*>/g)].map((m) => m[0]);
  assert.ok(imgs.length > 0);
  for (const img of imgs) {
    assert.match(img, /\swidth="\d+"/, `img without width: ${img}`);
    assert.match(img, /\sheight="\d+"/, `img without height: ${img}`);
    assert.match(img, /\salt="[^"]{12,}"/, `img without a descriptive alt: ${img}`);
    if (!/fetchpriority="high"/.test(img)) assert.match(img, /loading="lazy"/, `below-the-fold img not lazy: ${img}`);
  }
  for (const [source] of html.matchAll(/<source\b[^>]*>/g)) {
    assert.match(source, /\swidth="\d+"/, `source without width: ${source}`);
    assert.match(source, /\sheight="\d+"/, `source without height: ${source}`);
  }
});

test('landing CSS: hover only for fine pointers, motion behind reduced-motion queries, no remote URLs', async () => {
  const css = await readFile(path.join(SITE, 'assets/landing/landing.css'), 'utf8');
  assert.doesNotMatch(css, /@import\b/);
  assert.doesNotMatch(css, /url\(\s*["']?(?:https?:)?\/\//i);
  const rules = cssRules(css);
  assert.ok(rules.length > 50, 'stylesheet parsed');
  assert.ok(rules.some(([sel]) => sel === '.visit__svg'), 'the visit is drawn');
  for (const [sel, body, ats] of rules) {
    if (/:hover\b/.test(sel)) {
      assert.ok(ats.some((a) => /hover:\s*hover/.test(a) && /pointer:\s*fine/.test(a)), `${sel}: hover outside (hover: hover) and (pointer: fine)`);
    }
    if (/(^|;)\s*animation(-name)?\s*:/.test(body) && !/^(from|to|\d+%)/.test(sel)) {
      assert.ok(ats.some((a) => /prefers-reduced-motion/.test(a)), `${sel}: animation outside a prefers-reduced-motion query`);
    }
    if (/\banimation-timeline\s*:/.test(body)) {
      assert.ok(ats.some((a) => /@supports/.test(a)), `${sel}: scroll-driven animation outside @supports`);
    }
    assert.doesNotMatch(body, /transition\s*:\s*all\b/, `${sel}: transition: all`);
  }
  assert.ok(rules.some(([sel, body]) => /\.btn:active/.test(sel) && /transform/.test(body)), 'buttons have press feedback');
});

test('landing drawings: hidden from assistive tech, with the visit told in text', async () => {
  const html = await readFile(path.join(SITE, 'index.html'), 'utf8');
  const outer = [...html.matchAll(/<svg\b[^>]*>/g)].map((m) => m[0]).filter((s) => !/overflow="visible"/.test(s));
  for (const s of outer) assert.match(s, /aria-hidden="true"/, `drawing neither hidden nor named: ${s}`);
  const walk = html.slice(html.indexOf('<ol class="walk">'), html.indexOf('id="record-title"'));
  assert.equal([...walk.matchAll(/<li class="step">/g)].length, 11, 'every step of the drawn visit is also a list item');
  assert.match(html, /<figure class="week" aria-label="[^"]{40,}"/, 'the week says what it shows');
});

test('landing page is what scripts/landing-page writes from the seeded visits', async () => {
  const { render, load } = await import('../../../scripts/landing-page/build.mjs');
  const html = await readFile(path.join(SITE, 'index.html'), 'utf8');
  const data = load();

  // Read back from the page itself, so a mistake in the generator shows too.
  const { visit } = data;
  const sent = visit.events.filter((e) => e.class !== 'correlation_signal');
  const listed = [...html.matchAll(/<li class="step">[\s\S]*?<span class="t">([\d.]+) s<\/span><div><p><span class="ev">([^<]+)<\/span>/g)];
  assert.deepEqual(listed.map((m) => m[1]), sent.map((e) => (e.at_ms / 1000).toFixed(1)), 'step times');
  sent.forEach((e, i) => assert.ok(listed[i][2].includes(e.summary.split(' \u2192 ')[0].split(' ').at(-1)), `step ${i + 1} is ${e.summary}, the page says ${listed[i][2]}`));
  const acts = html.split('<li class="act').slice(1);
  let from = 0;
  for (const act of acts) {
    const last = from + [...act.matchAll(/<li class="step">/g)].length;
    const until = sent[last] ? sent[last].at_ms : Infinity;
    const fired = new Set(visit.events.filter((e) => e.at_ms >= sent[from].at_ms && e.at_ms < until).flatMap((e) => e.rules));
    for (const [, rule] of act.matchAll(/<b>([A-Z]+-\d{3})<\/b>/g)) assert.ok(fired.has(rule), `${rule} did not fire in steps ${from + 1} to ${last}`);
    from = last;
  }
  assert.equal(from, sent.length);

  // The week uses the console's Field: every visit is there, in both drawings.
  const touched = data.week.visits.reduce((n, v) => n + v.surfaces.length, 0);
  const week = html.slice(html.indexOf('<figure class="week"'), html.indexOf('class="week__axis"'));
  for (const id of ['v', 'w']) assert.equal([...week.matchAll(new RegExp(`href="#${id}-`, 'g'))].length, touched, `strokes in drawing ${id}`);
  assert.doesNotMatch(week, /mk--link|m-link/, 'rule links have no mark in the Field');

  // Not assert.equal: a diff of the whole page would bury the message.
  assert.ok(render(data) === html, 'site/index.html is out of date or edited by hand: change scripts/landing-page/page.html and run node scripts/landing-page/build.mjs');
});

test('landing palette: the evidence label is the only yellow, and both themes come from the tokens', async () => {
  const css = await readFile(path.join(SITE, 'assets/landing/landing.css'), 'utf8');
  for (const [sel, body] of cssRules(css)) {
    if (/--color-evidence/.test(body)) assert.equal(sel, '.ev', `${sel} uses the evidence colours`);
    assert.doesNotMatch(body, /#[0-9a-f]{3,8}\b|\brgb\(|\bhsl\(/i, `${sel}: a colour that is not a token`);
  }
  const html = await readFile(path.join(SITE, 'index.html'), 'utf8');
  assert.doesNotMatch(html, /data-theme=/, 'the page follows the system theme');
  assert.match(html, /(?:srcset|src)="assets\/landing\/img\/session-dark\.webp"/, 'the capture has a dark version');
});

test('landing assets: every file is used by the page or credited', async () => {
  const dir = path.join(SITE, 'assets/landing');
  const html = await readFile(path.join(SITE, 'index.html'), 'utf8');
  for (const name of await readdir(dir, { recursive: true })) {
    if (!/\.\w+$/.test(name)) continue;
    assert.ok(html.includes(`assets/landing/${name}`), `unused: assets/landing/${name}`);
  }
});

test('site pages load no scripts and only local or project assets', async () => {
  for (const page of ['index.html', 'design-system.html']) {
    const html = await readFile(path.join(SITE, page), 'utf8');
    assert.doesNotMatch(html, /<script\b/i, `${page} must not load scripts`);
    assert.doesNotMatch(html, /\sstyle\s*=/i, `${page} must not use inline styles`);
    assert.doesNotMatch(html, /\son[a-z]+\s*=/i, `${page} must not use inline handlers`);
    for (const [, ref] of html.matchAll(/(?:href|src|srcset)="([^"]+)"/g)) {
      if (ref.startsWith('#') || ref === './') continue;
      if (/^https?:\/\//.test(ref)) {
        assert.ok(ref.startsWith('https://github.com/metaforismo/AegisMesh'), `${page}: unexpected external link ${ref}`);
        continue;
      }
      await access(path.join(SITE, ref.split('#')[0]));
    }
    for (const [, id] of html.matchAll(/href="#([^"]+)"/g)) {
      assert.match(html, new RegExp(`id="${id}"`), `${page}: anchor #${id} has no target`);
    }
  }
});
