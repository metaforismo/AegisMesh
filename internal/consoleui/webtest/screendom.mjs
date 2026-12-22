// The fake DOM with what a whole screen needs on top of the builders:
// classList, dataset, insertBefore, simple selectors, matchMedia and the
// address. Still no HTML parser, so received text cannot pass by parsing.
import assert from 'node:assert/strict';
import { createFakeDocument } from './fakedom.mjs';

export const doc = createFakeDocument();
const proto = Object.getPrototypeOf(doc.body);
export const classes = (el) => (el.getAttribute('class') || '').split(' ').filter(Boolean);
Object.defineProperty(proto, 'classList', { get() {
  const el = this;
  const set = (list) => el.setAttribute('class', list.join(' '));
  return {
    add: (...c) => set([...new Set([...classes(el), ...c])]), remove: (...c) => set(classes(el).filter((x) => !c.includes(x))),
    contains: (c) => classes(el).includes(c), toggle: (c, on = !classes(el).includes(c)) => { if (on) set([...new Set([...classes(el), c])]); else set(classes(el).filter((x) => x !== c)); return on; },
  };
} });
Object.defineProperty(proto, 'dataset', { get() { return (this.data ||= {}); } });
Object.defineProperty(proto, 'children', { get() { return this.childNodes.filter((c) => c.nodeType === 1); } });
Object.defineProperty(proto, 'lastChild', { get() { return this.childNodes.at(-1) ?? null; } });
Object.defineProperty(proto, 'nextSibling', { get() { const p = this.parentNode?.childNodes || []; return p[p.indexOf(this) + 1] ?? null; } });
proto.insertBefore = function insertBefore(n, ref) {
  this.appendChild(n);
  if (ref) { this.childNodes.pop(); this.childNodes.splice(this.childNodes.indexOf(ref), 0, n); }
  return n;
};
proto.contains = function contains(n) { for (let p = n; p; p = p.parentNode) if (p === this) return true; return false; };
proto.scrollIntoView = () => {};
proto.getBoundingClientRect = () => ({ top: 100, bottom: 130, left: 0, right: 0, width: 0, height: 30 });

// One simple selector: tag, .class, [attr] or [attr="value"], in a list.
const matcher = (sel) => {
  const parts = sel.split(',').map((s) => s.trim()).map((s) => {
    const tests = [...s.matchAll(/^([a-z][a-z0-9-]*)|\.([A-Za-z0-9_-]+)|\[([a-z-]+)(?:="([^"]*)")?\]|#([a-z0-9-]+)/g)];
    return (el) => tests.length > 0 && tests.every(([, tag, cls, attr, value, id]) => (tag ? el.tagName === tag : cls ? classes(el).includes(cls) : id ? el.getAttribute('id') === id : el.hasAttribute(attr) && (value === undefined || el.getAttribute(attr) === value)));
  });
  return (el) => parts.some((p) => p(el));
};
const rawAll = proto.querySelectorAll;
proto.querySelectorAll = function querySelectorAll(q) { return rawAll.call(this, typeof q === 'function' ? q : matcher(q)); };
proto.querySelector = function querySelector(q) { return this.querySelectorAll(q)[0] || null; };
proto.closest = function closest(q) { const m = matcher(q); for (let p = this; p?.nodeType === 1; p = p.parentNode) if (m(p)) return p; return null; };
proto.matches = function matches(q) { return q.startsWith(':') ? false : matcher(q)(this); };

const listeners = {};
doc.addEventListener = (t, fn) => { (listeners[t] ||= new Set()).add(fn); };
doc.removeEventListener = (t, fn) => { listeners[t]?.delete(fn); };
doc.querySelector = () => null;
doc.documentElement = { hasAttribute: () => false };
export const press = (key, target = doc.body) => {
  const e = { key, target, defaultPrevented: false, preventDefault() { this.defaultPrevented = true; } };
  for (const fn of listeners.keydown || []) fn(e);
  return e;
};
export const listening = (t) => listeners[t]?.size || 0;

globalThis.document = doc;
globalThis.window = globalThis;
globalThis.innerWidth = 1440;
globalThis.innerHeight = 900;
globalThis.scrollBy = () => {};
globalThis.scrollTo = () => {};
globalThis.addEventListener ||= () => {};
globalThis.removeEventListener ||= () => {};
const kept = new Map();
globalThis.localStorage = { getItem: (k) => kept.get(k) ?? null, setItem: (k, v) => kept.set(k, String(v)), removeItem: (k) => kept.delete(k) };
export const view = { wide: true };
globalThis.matchMedia = (q) => ({ matches: /min-width/.test(q) ? view.wide : /max-width/.test(q) ? !view.wide : false, addEventListener() {}, removeEventListener() {} });
globalThis.location = { hash: '', replace(h) { this.hash = h; } };

export const has = (c) => (n) => classes(n).includes(c);
export const tag = (t) => (n) => n.tagName === t;
export const all = (root, pred) => root.querySelectorAll(pred);
export const one = (root, pred) => { const r = all(root, pred); assert.ok(r.length >= 1, 'found'); return r[0]; };
export const h1 = (root) => { const r = all(root, tag('h1')); assert.equal(r.length, 1, 'one h1'); return r[0].textContent; };
export const settle = () => new Promise((resolve) => setTimeout(resolve, 25));
export const hrefs = (root) => all(root, tag('a')).map((a) => a.getAttribute('href'));

export const NOW = Date.now();
export const iso = (ms) => new Date(ms).toISOString();
export const EVIL = '<img src=x onerror=alert(1)>‮txt.exe';
export const sid = (n) => n.toString(16).padStart(32, '0');
export const missing = async () => { throw Object.assign(new Error('no route'), { status: 404, code: 'not_found' }); };

export function ctx(api, { query = {}, params = {}, can = () => true, name = 'x', path = 'x', ...rest } = {}) {
  const c = {
    api: { node: async () => null, ...api }, route: { name, path, query, params }, signal: new AbortController().signal, can, went: [], titles: [], toolNodes: [],
    navigate(h) { c.went.push(h); }, tools(...n) { c.toolNodes.push(...n); }, setTitle(t) { c.titles.push(t); }, rerender() { c.rerendered = true; }, session: {}, me: { id: 'cfg:ana', name: 'ana' }, liveSlot: doc.createElement('div'), ...rest,
  };
  return c;
}

// Received text may only sit in Text nodes under an evidence label.
export function assertEvidence(root, needle = 'onerror') {
  const holders = all(root, (n) => n.childNodes.some((c) => c.nodeType === 3 && c.data.includes(needle)));
  assert.ok(holders.length >= 1, 'the text is shown');
  for (const el of holders) assert.ok(classes(el).some((c) => c === 'evidence' || c.startsWith('json-')), `${el.tagName}.${classes(el).join('.')} shows received text outside an evidence label`);
}

export const event = (n, o = {}) => ({ id: sid(n), time: iso(NOW - n * 60e3), seq: n, sensor: { id: 'web', kind: 'http', listen: '' }, classification: 'interaction', source: `192.0.2.${n}`, summary: `GET /${n}`, severity: '', rule_ids: [], action: '', ...o });
export const visit = (n, o = {}) => ({
  id: sid(n), source: `192.0.2.${n}`, first_seen: iso(NOW - (n + 1) * 3600e3), last_seen: iso(NOW - n * 3600e3), duration_ms: 3600e3, event_count: 9, sensors: ['web', 'ssh-decoy'], sensor_kinds: ['http', 'ssh'],
  max_severity: 'low', classification_counts: { interaction: 9 }, rule_ids: [], cadence: { median_gap_ms: 1000 }, automation: { assessment: 'mixed', evidence: [] }, campaign_id: null, actor: { assessment: 'inconclusive', signals: [] }, ...o,
});
