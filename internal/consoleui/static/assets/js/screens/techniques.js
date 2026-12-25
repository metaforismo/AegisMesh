// Techniques: which of the techniques our rules relate to had events, and
// which did not. The three frameworks stand side by side, each with what was
// seen on top, longest bar first, and what was not as a quiet list under it.
// It is never coverage, technique execution or attribution.

import { h, mount } from '../lib/dom.js';
import { href, normalizeWindow, TECHNIQUE_FRAMEWORKS } from '../lib/route.js';
import { formatCount, formatRelative } from '../lib/format.js';
import { frameworkLabel, boundsNote } from '../lib/story.js';
import { pageHead, segmented, empty } from '../ui/components.js';

const WINDOWS = [['1h', '1h'], ['24h', '24h'], ['7d', '7d']];
const WHEN = { '1h': 'the last hour', '24h': 'the last 24 hours', '7d': 'the last 7 days' };
const TECH_ID = /^[A-Za-z0-9.]{1,32}$/;
const RULE_ID = /^[A-Za-z0-9_.:-]{1,64}$/;

const seenOf = (t) => Number(t?.observed_event_count) || 0;
const rulesOf = (t) => (Array.isArray(t?.rule_ids) ? t.rule_ids : []).filter((r) => RULE_ID.test(r));

// Seen first, most events first; the rest keep the catalog's order.
export function splitTechniques(list) {
  const all = (Array.isArray(list) ? list : []).filter((t) => t && typeof t === 'object');
  return { seen: all.filter((t) => seenOf(t) > 0).sort((a, b) => seenOf(b) - seenOf(a)), quiet: all.filter((t) => seenOf(t) === 0), all };
}

// The events filter takes one rule. A technique with several leads to its
// first, and each rule is a link of its own.
function seenRow(t, max, since) {
  const rules = rulesOf(t);
  const n = seenOf(t);
  const fill = h('span', { class: 'bar-list__fill' });
  fill.style.transform = `scaleX(${(n / Math.max(1, max)).toFixed(4)})`;
  const name = [h('code', { class: 'tech__id' }, String(t.id)), h('span', { class: 'tech__name' }, String(t.name || ''))];
  return h('li', { class: 'tech', 'data-tech': TECH_ID.test(t.id) ? t.id : null },
    h('p', { class: 'tech__top' },
      rules.length ? h('a', { class: 'tech__link', href: href('events', { rule: rules[0], since }), title: `Events citing ${rules[0]}` }, name) : h('span', { class: 'tech__link' }, name),
      h('strong', { class: 'tech__n' }, formatCount(n), h('span', { class: 'visually-hidden' }, ' events'))),
    h('span', { class: 'bar-list__track', 'aria-hidden': 'true' }, fill),
    h('p', { class: 'tech__sub' }, h('span', { class: 'tech__rules' }, rules.map((r) => h('a', { href: href('events', { rule: r, since }) }, h('code', null, r)))), h('span', null, `seen ${formatRelative(t.last_seen)}`)));
}

function framework(f, list, since) {
  const s = splitTechniques(list);
  const max = seenOf(s.seen[0]);
  return h('section', { class: ['area', 'techs'], id: `fw-${f}`, 'aria-labelledby': `fw-${f}-t` },
    h('div', { class: 'techs__head' },
      h('h2', { id: `fw-${f}-t`, tabindex: '-1' }, frameworkLabel(f)),
      h('p', null, h('strong', null, formatCount(s.seen.length)), ` of ${formatCount(s.all.length)} had events`),
      h('span', { class: 'techs__tally', 'aria-hidden': 'true' }, [...s.seen, ...s.quiet].map((t) => h('i', { class: seenOf(t) ? 'is-seen' : '' })))),
    s.seen.length ? h('ol', { class: 'techs__seen', 'aria-label': 'Had events, most first' }, s.seen.map((t) => seenRow(t, max, since))) : h('p', { class: 'quiet' }, 'None had events.'),
    s.quiet.length ? [
      h('h3', { class: 'techs__sub' }, 'No events'),
      h('ul', { class: 'techs__quiet' }, s.quiet.map((t) => h('li', { 'data-tech': TECH_ID.test(t.id) ? t.id : null, title: rulesOf(t).length ? `Related rules: ${rulesOf(t).join(', ')}` : null }, h('code', null, String(t.id)), h('span', null, String(t.name || '')))))] : null);
}

export default {
  title: 'Techniques',
  async render(root, ctx) {
    const window = normalizeWindow(ctx.route.query.window);
    const res = await ctx.api.coverage(window, { signal: ctx.signal });
    const given = Array.isArray(res.frameworks) ? res.frameworks : [];
    const since = typeof res.since === 'string' ? res.since : '';
    const cols = TECHNIQUE_FRAMEWORKS.map((f) => [f, given.find((x) => x?.framework === f)?.techniques || []]).filter(([, l]) => l.length);
    const every = cols.flatMap(([, l]) => l);
    const seen = every.filter((t) => seenOf(t) > 0).length;

    // A link may point at one framework (`f`) and one technique (`t`).
    const point = (r, scroll) => {
      for (const el of root.querySelectorAll('.is-target')) el.classList.remove('is-target');
      const f = TECHNIQUE_FRAMEWORKS.includes(r.query.f) ? r.query.f : '';
      const area = f ? root.querySelector(`#fw-${f}`) : null;
      const t = typeof r.query.t === 'string' && TECH_ID.test(r.query.t) ? r.query.t : '';
      const cell = t ? (area || root).querySelector(`[data-tech="${t}"]`) : null;
      cell?.classList.add('is-target');
      if (scroll && (cell || area)) (cell || area).scrollIntoView({ block: cell ? 'center' : 'start' });
    };

    ctx.tools?.(segmented({ label: 'Time window', options: WINDOWS, value: window, onChange: (w) => ctx.navigate(href('techniques', { window: w, f: ctx.route.query.f || '' })) }));
    mount(root,
      pageHead({
        title: seen ? `${formatCount(seen)} of ${formatCount(every.length)} related techniques had events` : `No related technique had events in ${WHEN[window]}`,
        lead: every.length ? ['Counted by the rules that fired: not coverage, and not proof a technique was used.', res.bounds?.scan_truncated ? h('span', { class: 'page-head__qual' }, ' Older events are past the scan limit.') : null] : null,
        about: [
          ['What is counted', 'The techniques the detection and correlation rules relate to, and how many events in the window cited those rules. The relations are editorial.'],
          ['What “no events” means', 'No related rule fired in this window. It does not mean the technique was absent, or that it would be detected. One with events means a related rule fired, not that the technique was used or succeeded.'],
          typeof res.interpretation === 'string' && res.interpretation ? ['From the server', res.interpretation] : null,
          ['What it is built from', boundsNote(res.bounds)],
        ],
      }),
      cols.length ? h('div', { class: 'techgrid' }, cols.map(([f, l]) => framework(f, l, since))) : h('div', { class: 'area' }, empty('No rule relates to a framework here', '', h('a', { class: 'btn', href: href('rules') }, 'See the rules'), { icon: 'matrix' })));
    return { update: (r) => point(r, true), mounted: () => point(ctx.route, Boolean(ctx.route.query.f || ctx.route.query.t)) };
  },
};
