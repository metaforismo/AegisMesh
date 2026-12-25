// Decoys: what is out there, what each one pretends to be, and who is
// touching it.
//
// A decoy is a lane, here as on the Field: the same well, the same time
// axis. Its counts come from GET /decoys (this node's own evidence); the
// shape in its lane from the overview's per-sensor buckets; whether it runs
// from GET /sensors; whether what was planted in it came back from
// GET /honeytokens. Only the first is required. Every value is configuration
// metadata or a count: no body, prompt, file or token value is ever returned.

import { h, svg, mount } from '../lib/dom.js';
import { href, normalizeWindow } from '../lib/route.js';
import { formatCount } from '../lib/format.js';
import { plural } from '../lib/insight.js';
import { isDecoyKind } from '../lib/taxonomy.js';
import { sensorBuckets, bucketTrace } from '../lib/chart.js';
import { normalizeDecoy, normalizeToken, pretence, decoyFace, catalogBoundsNote } from '../lib/catalogs.js';
import { pageHead, segmented, empty, glyph, timeEl } from '../ui/components.js';
import { icon } from '../ui/icons.js';

export const WINDOW_CHOICES = [['1h', '1h'], ['24h', '24h'], ['7d', '7d']];
export const WINDOW_TEXT = { '1h': 'the last hour', '24h': 'the last 24 hours', '7d': 'the last 7 days' };
const WINDOW_MS = { '1h': 3600e3, '24h': 86400e3, '7d': 7 * 86400e3 };
const AXIS = { '1h': ['1 hour ago', '30 min', 'now'], '24h': ['24 hours ago', '12 hours', 'now'], '7d': ['7 days ago', '3.5 days', 'now'] };
// Rounded to the minute so a drill-down matches the window counted.
export const windowStart = (w) => new Date(Math.floor((Date.now() - WINDOW_MS[w]) / 60000) * 60000).toISOString().replace('.000Z', 'Z');

// Activity in a lane: one bar per bucket, and a diamond where a canary was
// touched. One scale for every lane, so lanes compare; the rare burst past
// it stops at the top.
export function laneShape(series, max) {
  const tr = series ? bucketTrace(series) : null;
  if (!tr) return null;
  const n = tr.bins.length;
  const bars = svg('svg', { class: 'dlane__bars', viewBox: `0 0 ${n} 100`, preserveAspectRatio: 'none', 'aria-hidden': 'true', focusable: 'false' },
    tr.bins.map((v, i) => {
      if (!(v > 0)) return null;
      const y = Math.min(100, Math.max(6, (v / max) * 100));
      return svg('rect', { x: i + 0.12, width: 0.76, y: 100 - y, height: y });
    }));
  const marks = series.map((b, i) => {
    if (!(Number(b.canary_invocation) > 0)) return null;
    const m = h('span', { class: 'dlane__canary' }, glyph('canary_invocation'));
    m.style.left = `${(((i + 0.5) / n) * 100).toFixed(2)}%`;
    return m;
  });
  return [bars, h('span', { class: 'dlane__marks', 'aria-hidden': 'true' }, marks)];
}

// The scale: the 98th percentile bucket, so one burst does not flatten the
// other lanes.
export function laneScale(all) {
  const v = all.flatMap((s) => (s ? bucketTrace(s)?.bins || [] : [])).filter((x) => x > 0).sort((a, b) => a - b);
  return Math.max(1, v[Math.floor((v.length - 1) * 0.98)] || 1);
}

function plantedLine(d, tokens) {
  if (!d.honeytokenIds.length) return null;
  return h('p', { class: 'dlane__keys' }, d.honeytokenIds.map((id) => {
    const back = tokens?.get(id)?.hits > 0;
    return h('a', { class: ['token-link', back ? 'is-back' : ''], href: href('honeytokens', { t: id }) },
      back ? glyph('canary_invocation') : icon('key', { size: 'xs' }), h('code', null, id), back ? h('span', null, 'came back') : null);
  }));
}

function lane(d, { series, max, state, tokens, since }) {
  const down = Boolean(state) && state !== 'running';
  const events = href('events', { sensor: d.id, since });
  return h('li', { class: ['dlane', d.events ? '' : 'is-quiet', down ? 'is-down' : ''] },
    h('div', { class: 'dlane__who' },
      h('span', { class: 'dlane__face', 'aria-hidden': 'true' }, icon(decoyFace(d.raw), { size: 'lg' })),
      h('div', { class: 'dlane__id' },
        h('h2', null, h('a', { href: events }, h('code', null, d.id))),
        h('p', { class: 'dlane__as' }, pretence(d.raw)),
        h('p', { class: 'dlane__at' }, d.listen ? h('code', null, d.listen) : 'No listen address'),
        plantedLine(d, tokens))),
    h('a', { class: 'dlane__lane', href: events, tabindex: '-1', 'aria-hidden': 'true' },
      d.events ? laneShape(series, max) : h('span', { class: 'dlane__none' }, down ? 'Not listening' : 'Nobody yet')),
    h('div', { class: 'dlane__count' },
      h('p', null, h('strong', null, formatCount(d.events)), d.events === 1 ? ' event' : ' events'),
      down ? h('a', { class: 'is-warn', href: href('sensors') }, icon('warn', { size: 'sm' }), state === 'failed' ? 'Failed to start' : 'Stopped') : null,
      d.lastActivity ? h('p', { class: 'note' }, timeEl(d.lastActivity, { relative: true })) : null));
}

export default {
  title: 'Decoys',
  async render(root, ctx) {
    const window = normalizeWindow(ctx.route.query.window);
    const opts = { signal: ctx.signal };
    const optional = (name, ...args) => (ctx.api[name] ? ctx.api[name](...args, opts).catch(() => null) : null);
    const [res, ov, sens, tok] = await Promise.all([ctx.api.decoys(window, opts), optional('overview', window), optional('sensors'), optional('honeytokens', window)]);
    const list = (Array.isArray(res?.decoys) ? res.decoys : []).filter((d) => !d?.kind || isDecoyKind(d.kind)).map((raw) => ({ ...normalizeDecoy(raw), raw }));
    const when = WINDOW_TEXT[window];
    ctx.tools?.(segmented({ label: 'Time window', options: WINDOW_CHOICES, value: window, onChange: (w) => ctx.navigate(href('decoys', { window: w })) }));
    const about = [
      ['What a visitor sees', 'Services that answer like the real thing, workspaces that list files and run lookups, and credentials that look usable because they were planted to be found.'],
      ['What is really there', 'Nothing behind them. No model runs, no shell or file system is reached, no query touches a database: every answer is fixed configuration, and tool calls never execute. The only real thing is the record of what was asked, when, and from where.'],
      ['What is counted', catalogBoundsNote(res?.bounds, when)],
      Array.isArray(ov?.by_node) ? ['What is drawn in the lanes', 'Everything recorded under the decoy’s id, including copies forwarded by nodes whose decoy has the same id.'] : null,
      ['Planted bait', 'Found in the replies written in the configuration itself. Bait kept in a separate body file is not detected here.'],
      ['Changing decoys', 'They come from the configuration file. The console cannot add, change or stop one.'],
    ].filter(Boolean);

    if (!list.length) {
      mount(root, pageHead({ title: 'No decoys configured', about }),
        h('div', { class: 'area' }, empty('Nothing is out there yet', 'Decoys come from this node’s configuration file; other tenants than the node’s own see none. To start with AI-service and MCP decoys on loopback:',
          h('code', { class: 'cmd' }, 'aegismesh init --profile ai-decoy --dir ./ai-lab'), { art: 'decoys' })));
      return;
    }

    const states = new Map((Array.isArray(sens?.sensors) ? sens.sensors : []).map((s) => [s.id, s.state]));
    const tokens = tok ? new Map((Array.isArray(tok.honeytokens) ? tok.honeytokens : []).map(normalizeToken).map((t) => [t.id, t])) : null;
    const series = new Map(list.map((d) => { const s = ov ? sensorBuckets(ov, d.id) : null; return [d.id, s?.status === 'ok' ? s.buckets : null]; }));
    const max = laneScale([...series.values()]);
    const ordered = [...list].sort((a, b) => b.events - a.events || a.id.localeCompare(b.id));
    const touched = list.filter((d) => d.events > 0).length;
    const down = list.filter((d) => states.has(d.id) && states.get(d.id) !== 'running').length;
    const planted = new Set(list.flatMap((d) => d.honeytokenIds));
    const back = tokens ? [...planted].filter((id) => tokens.get(id)?.hits).length : 0;
    const since = windowStart(window);
    const n = list.length;

    mount(root,
      pageHead({
        title: touched === 0 ? `Nobody touched ${n === 1 ? 'the decoy' : `the ${n} decoys`} in ${when}`
          : touched === n ? `${n === 1 ? 'The decoy was' : n === 2 ? 'Both decoys were' : `All ${n} decoys were`} touched in ${when}`
            : `${touched} of ${n} decoys were touched in ${when}`,
        lead: [
          down ? [h('a', { class: 'lead-link', href: href('sensors') }, h('strong', null, String(down)), down === 1 ? ' decoy is not running' : ' decoys are not running'), '. '] : null,
          planted.size ? [h('a', { class: 'lead-link', href: href('honeytokens', { window }) }, h('strong', null, String(planted.size)), ` ${planted.size === 1 ? 'piece of bait is' : 'pieces of bait are'} planted in them`), tokens ? (back === 0 ? ', and none came back.' : back === planted.size && back > 1 ? ', and all came back.' : `, and ${back} came back.`) : '.'] : 'No bait is planted in them.',
          res?.bounds?.scan_truncated ? h('span', { class: 'page-head__qual' }, ' Newest events only.') : null,
        ],
        about,
      }),
      h('div', { class: 'dlanes' },
        h('ul', { class: 'dlanes__list', 'aria-label': `Decoys, with ${plural(list.reduce((m, d) => m + d.events, 0), 'event')} in ${when}` },
          ordered.map((d) => lane(d, { series: series.get(d.id), max, state: states.get(d.id), tokens, since }))),
        h('p', { class: 'dlanes__axis', 'aria-hidden': 'true' }, AXIS[window].map((t) => h('span', null, t)))),
      ov ? h('p', { class: ['dlanes__key', 'note'] }, h('span', { class: 'dlanes__bar', 'aria-hidden': 'true' }), 'Events, all lanes on one scale', glyph('canary_invocation'), 'A decoy tool was called') : null);
  },
};
