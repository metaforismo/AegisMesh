// Campaigns: visits from different sources that took the same steps. Each one
// is shown by its route, on the surfaces it crossed, so two campaigns look as
// different as they are. Similar behaviour, never attribution.

import { h, mount } from '../lib/dom.js';
import { href } from '../lib/route.js';
import { formatRelative, formatDateTime } from '../lib/format.js';
import { normalizeCampaign, spanText, plural, isMissingEndpoint } from '../lib/insight.js';
import { boundsNote, stageMeta } from '../lib/story.js';
import { campaignsAnswer, readingsText } from '../lib/playbook.js';
import { pageHead, empty, sevChip, evidence, segmented } from '../ui/components.js';
import { readMemory, sinceDay } from '../lib/memory.js';
import { surfacesText } from '../lib/visit.js';
import { playbookGlyph } from '../ui/playbook.js';
import { visitStrip } from '../ui/presence.js';

export const campaignHref = (id) => href('campaigns', id);

// The honest state for a server that predates a screen.
export function olderServer(what, detail, action) {
  return h('div', { class: 'area' }, empty(`This server does not provide ${what} yet`, detail, action, { icon: 'info' }));
}

// A campaign the memory alone still shows has no steps to name it by: what
// its rules were about, and where.
export function rememberedName(c) {
  const stages = c.stages.map((s) => stageMeta(s).label).filter(Boolean);
  return `${stages.length ? stages.join(', ') : 'The same steps'} on ${surfacesText(c.sensorKinds)}`;
}
function rememberedRow(raw, { start, end }) {
  const c = normalizeCampaign({ ...raw, session_count: raw?.visits });
  return h('li', { class: 'crow' }, h('a', { class: 'crow__link', href: campaignHref(c.id), 'data-row-link': '' },
    h('span', { class: ['crow__route', 'is-ready'] }, visitStrip([], { start, end, first: c.firstSeen, last: c.lastSeen, ends: true })),
    h('span', { class: 'crow__main' },
      h('span', { class: 'crow__label' }, rememberedName(c)),
      h('span', { class: 'crow__facts' }, `${plural(c.sourceCount, 'source')} in ${plural(c.sessionCount, 'visit')}`)),
    h('span', { class: 'crow__side' }, sevChip(c.maxSeverity), h('span', { class: 'vrow__when', title: formatDateTime(c.lastSeen) }, formatRelative(c.lastSeen)))));
}

function row(raw, mem) {
  const c = normalizeCampaign(raw);
  const span = spanText(c.firstSeen, c.lastSeen);
  const art = h('span', { class: 'crow__route' });
  const reads = readingsText(raw?.automation_counts);
  const body = [art,
    h('span', { class: 'crow__main' },
      h('span', { class: 'crow__label' }, c.label ? evidence(c.label, { max: 120 }) : 'A route without a name'),
      h('span', { class: 'crow__facts' }, `${plural(c.sourceCount, 'source')} in ${plural(c.sessionCount, 'visit')}${span ? `, ${span}` : ''}`),
      mem && raw?.before_sample === true && raw.memory ? h('span', { class: 'crow__reads' }, `Since ${sinceDay(raw.memory.first_seen)}: ${plural(Number(raw.memory.source_count) || 0, 'source')} in ${plural(Number(raw.memory.visits) || 0, 'visit')}`) : null,
      reads ? h('span', { class: 'crow__reads' }, reads) : null),
    h('span', { class: 'crow__side' }, sevChip(c.maxSeverity), h('span', { class: 'vrow__when', title: formatDateTime(c.lastSeen) }, formatRelative(c.lastSeen)))];
  const li = h('li', { class: 'crow' }, c.id ? h('a', { class: 'crow__link', href: campaignHref(c.id), 'data-row-link': '' }, body) : h('div', { class: 'crow__link' }, body));
  return { li, art, c };
}

export default {
  title: 'Campaigns',
  async render(root, ctx) {
    let res;
    try {
      res = await ctx.api.campaigns({ signal: ctx.signal });
    } catch (err) {
      if (!isMissingEndpoint(err)) throw err;
      mount(root, pageHead({ title: 'Campaigns' }), olderServer('campaigns', 'Visits work as before.', h('a', { class: ['btn', 'btn--primary'], href: href('sessions') }, 'Read the visits')));
      return undefined;
    }
    const items = Array.isArray(res?.items) ? res.items : [];
    const answer = campaignsAnswer(res);
    const mem = readMemory(res?.visitor_memory);
    const rows = items.map((c) => row(c, mem));
    const remembered = (mem && Array.isArray(res.remembered) ? res.remembered : []).filter((c) => normalizeCampaign(c).id);
    const more = Number(res?.total_remembered) || remembered.length;
    const span = { start: Date.parse(mem?.countingSince || mem?.since) || Date.now() - 7 * 86400e3, end: Date.parse(res?.generated_at) || Date.now() };
    let order = 'recent';
    const list = h('ol', { class: 'crows', 'aria-label': 'Campaigns' });
    const paint = () => mount(list, (order === 'recent' ? rows : [...rows].sort((a, b) => b.c.sourceCount - a.c.sourceCount)).map((r) => r.li));
    paint();

    // The list does not carry the steps. A route is read from its campaign
    // when its row comes near the screen, two at a time.
    const waiting = [];
    let running = 0;
    const next = () => {
      while (running < 2 && waiting.length && !ctx.signal.aborted) {
        const r = waiting.shift();
        running++;
        Promise.resolve(ctx.api.campaign?.(r.c.id, { signal: ctx.signal }))
          .then((d) => { const c = normalizeCampaign(d); if (c.steps.length) mount(r.art, playbookGlyph(c)); r.art.classList.add('is-ready'); })
          .catch(() => {})
          .finally(() => { running--; next(); });
      }
    };
    const want = (r) => { if (r.c.id && !r.asked) { r.asked = true; waiting.push(r); next(); } };
    const seen = typeof IntersectionObserver === 'function'
      ? new IntersectionObserver((entries) => { for (const e of entries) if (e.isIntersecting) { seen.unobserve(e.target); want(rows.find((r) => r.li === e.target)); } }, { rootMargin: '300px 0px' })
      : null;
    rows.forEach((r, i) => { if (!seen || i < 8) want(r); else seen.observe(r.li); });

    const quals = [answer.listed < answer.total ? `${plural(answer.listed, 'campaign')} listed.` : '', res?.bounds?.scan_truncated || (res?.truncated && answer.listed >= answer.total) ? 'Older visits are past the scan limit.' : ''].filter(Boolean).join(' ');
    const sorter = h('div');
    const paintSorter = () => mount(sorter, segmented({ label: 'Order', options: [['recent', 'Latest'], ['size', 'Most sources']], value: order, onChange: (v) => { order = v; paint(); paintSorter(); } }));
    paintSorter();
    mount(root,
      pageHead({
        title: answer.title,
        lead: items.length ? ['Similar steps from different sources, not proof of one operator.', quals ? h('span', { class: 'page-head__qual' }, ` ${quals}`) : null] : null,
        about: [
          ['What a campaign is', 'Visits from at least two sources that took the same steps in the same order. Public tools and copied playbooks produce identical steps, and NAT or relays can make one actor look like many sources. Use a campaign to decide what to watch or harden, not to name who is behind it.'],
          mem ? ['How far back', `The routes and the first line of figures come from the newest events. “Since” is what the console remembers of the same steps, and includes them. ${mem.since ? `Visits are remembered in full since ${sinceDay(mem.since)}.` : ''}`] : null,
          ['How to read a route', 'Each lane is a protocol and each dot a shared step, left to right. A ring is a step only some of the visits took.'],
          ['What was compared', `${Number.isFinite(Number(res?.scanned_sessions)) ? `${plural(Number(res.scanned_sessions), 'visit')} from the newest events` : 'Visits from the newest events'}${res?.generated_at ? `, ${formatRelative(res.generated_at)}` : ''}.${res?.truncated ? ' The limit on compared visits or listed campaigns was reached.' : ''} ${boundsNote(res?.bounds)}`],
        ].filter(Boolean),
      }),
      items.length
        ? [items.length > 2 ? h('div', { class: 'filterline' }, sorter) : null, h('div', { class: 'area area--rows' }, list)]
        : h('div', { class: 'area' }, empty('No two sources took the same steps', 'Most contact with decoys is one-off scanning, so this is normal.', h('a', { class: ['btn', 'btn--primary'], href: href('sessions', { window: '7d' }) }, 'Show 7 days of visits'), { art: true })),
      remembered.length ? h('section', { class: ['area', 'area--list'], 'aria-labelledby': 'remembered-title' },
        h('div', { class: 'area__head' }, h('h2', { id: 'remembered-title' }, `${plural(more, 'earlier campaign')}, remembered only`)),
        h('p', { class: ['note', 'area__note'] }, `At most one address with these steps is left in the events that are read here, so the steps themselves cannot be shown. A line runs from the first visit to the last, since ${sinceDay(mem.countingSince || mem.since)}.${more > remembered.length ? ` The newest ${remembered.length} are listed.` : ''}`),
        h('ol', { class: 'crows' }, remembered.map((c) => rememberedRow(c, span)))) : null);
    return { cleanup: () => seen?.disconnect() };
  },
};
