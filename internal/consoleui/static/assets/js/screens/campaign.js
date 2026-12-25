// One campaign: the drawing is the page. The shared route runs across the
// surfaces it used, and every visit stands under it on the same steps, so who
// skipped what, and who was slower, is seen rather than read. Below: the
// steps in words, and what the visits have in common. Never attribution.

import { h, mount } from '../lib/dom.js';
import { href } from '../lib/route.js';
import { formatCount, formatDateTime, formatRelative } from '../lib/format.js';
import { normalizeCampaign, basisText, spanText, plural, listJoin, isCampaignId, clientName } from '../lib/insight.js';
import { surfaceName, surfacesText, visitBrief, readingOf } from '../lib/visit.js';
import { readMemory, rememberedVisits, sinceDay, memoryNotes } from '../lib/memory.js';
import { stageMeta, boundsNote } from '../lib/story.js';
import { pageHead, kv, sevChip, evidence, timeEl, empty, copyable, chip } from '../ui/components.js';
import { mixView, campaignScoreView, sourceChips } from '../ui/insight.js';
import { playbookView } from '../ui/playbook.js';
import { openInvestigationFrom } from '../ui/open-investigation.js';
import { downloadMenu } from '../ui/download-menu.js';
import { trackGlyph } from '../ui/track.js';
import { historyStrip } from '../ui/history.js';
import { rememberedName } from './campaigns.js';

// How many visits of a remembered campaign are listed one by one.
const REMEMBERED = 12;
const sessionHref = (id) => href('sessions', id);
const side = (title, ...body) => h('section', { class: 'side' }, h('h2', null, title), body);

// How many steps every visit took: the ones the server counted for all of
// them, which are the ones the list below marks "Every visit". The server
// compares fewer than that to find the campaign (`fingerprint_steps`); it is
// the fallback when it did not count.
export function sharedSteps(raw, c) {
  const every = c.steps.filter((s) => s.sessions !== null && s.sessions >= c.sessionCount).length;
  if (every) return every;
  return Number.isInteger(raw?.fingerprint_steps) && raw.fingerprint_steps > 0 ? raw.fingerprint_steps : c.steps.length;
}

// "9 that every visit took, then 2 that only some did."
export function stepsSentence(c, shared) {
  const rest = c.steps.length - shared;
  if (!c.steps.length || c.steps.some((s) => s.sessions === null)) return '';
  return rest > 0 ? `${shared} that every visit took and ${rest} that only some did.` : 'Every visit took all of them.';
}

function stepsInWords(c, view) {
  const list = h('ol', { class: 'steps' }, c.steps.map((s, i) => {
    const n = s.sessions;
    const li = h('li', { class: 'step' },
      h('span', { class: 'step__n' }, String(i + 1)),
      h('span', { class: 'step__mark', 'aria-hidden': 'true' }, h('span', { class: ['rdot', n !== null && c.sessionCount && n < c.sessionCount ? 'rdot--some' : ''] })),
      h('div', { class: 'step__body' }, evidence(s.shape || 'step', { max: 120 }), h('span', { class: 'step__meta' }, h('span', null, surfaceName(s.kind)), s.stage ? h('span', { title: stageMeta(s.stage).hint || null }, stageMeta(s.stage).label) : null, s.rules.length ? h('span', { class: 'chip-row' }, s.rules.slice(0, 4).map((r) => chip(r.sessions < (n ?? r.sessions) ? `${r.value}, ${formatCount(r.sessions)} of ${formatCount(n)}` : r.value, { mono: true }))) : null)),
      h('span', { class: 'step__when' }, n === null ? 'Not counted' : n >= c.sessionCount ? 'Every visit' : [h('span', null, `${formatCount(n)} of ${formatCount(c.sessionCount)} visits`), s.unknown ? h('span', { class: 'note', title: 'They went on past the steps that were compared' }, `${formatCount(s.unknown)} not known`) : null]));
    li.addEventListener('pointerenter', () => view.hot(i, true));
    li.addEventListener('pointerleave', () => view.hot(i, false));
    return li;
  }));
  return list;
}

// What every visit has, apart from what only some have. A server before round
// 12 sends unions, which are then called that.
function sharedSide(raw, c) {
  const ruleChip = (r, text = r) => h('a', { class: 'rule-link', href: href('events', { rule: r }), title: `Events citing ${r}` }, chip(text, { mono: true }));
  const why = c.basis.length ? h('p', null, `${listJoin(c.basis.map(basisText)).replace(/^./, (x) => x.toUpperCase())}.`) : h('p', { class: 'quiet' }, 'The server did not say.');
  if (!c.shared) {
    const clients = Array.isArray(raw?.client_families) ? raw.client_families.filter((f) => typeof f === 'string') : [];
    return [side('What they share', why), !c.ruleIds.length && !clients.length ? null : side('Found in at least one visit', h('p', { class: 'note' }, 'Rules that fired, and names the clients gave themselves. Not shared by all of them.'),
      c.ruleIds.length ? h('p', { class: 'chip-row' }, c.ruleIds.map((r) => ruleChip(r))) : null,
      clients.length ? h('p', null, listJoin(clients.map(clientName)), '.') : null)];
  }
  const every = (l) => l.filter((x) => x.sessions >= c.sessionCount);
  const some = (l) => l.filter((x) => x.sessions < c.sessionCount);
  const of = (x) => `${formatCount(x.sessions)} of ${formatCount(c.sessionCount)}`;
  const { rules, clients } = c.shared;
  return [
    side('What they share', why,
      every(rules).length ? h('p', { class: 'chip-row' }, every(rules).map((x) => ruleChip(x.value))) : null,
      every(clients).length ? h('p', null, `All of them called themselves: ${every(clients).map((x) => clientName(x.value)).join(', ')}.`) : null),
    some(rules).length || some(clients).length ? side('Only some of them',
      some(rules).length ? h('p', { class: 'chip-row' }, some(rules).map((x) => ruleChip(x.value, `${x.value}, ${of(x)}`))) : null,
      some(clients).length ? h('p', null, `Called themselves: ${some(clients).map((x) => `${clientName(x.value)} (${of(x)})`).join(', ')}.`) : null) : null];
}

// The same steps before the visits that are drawn: how many, since when.
const strip = (raw, mem) => {
  const visits = rememberedVisits({ visit_list: raw.remembered_visits });
  return visits.length ? [historyStrip(visits, { start: mem.countingSince || mem.since, first: raw.memory?.first_seen }), visits.length < Number(raw.memory?.visits) ? h('p', { class: 'note' }, `The newest ${formatCount(visits.length)} visits are drawn.`) : null] : null;
};
function sinceThen(raw, old, mem) {
  return h('section', { class: 'others', 'aria-labelledby': 'since-title' },
    h('div', { class: 'area__head' }, h('h2', { id: 'since-title' }, `Since ${sinceDay(old.first_seen)}: ${plural(Number(old.source_count) || 0, 'source')} in ${plural(Number(old.visits) || 0, 'visit')}`)),
    strip(raw, mem),
    h('p', { class: 'note' }, 'Remembered in all, including the visits below. Only those can still be compared step by step.'));
}

// Only the memory still has it: when, who and how severe, without the steps.
// Nothing here can open a case or a file: both need the events.
function rememberedCampaign(root, ctx, raw, c, mem) {
  const visits = rememberedVisits({ visit_list: raw.remembered_visits });
  const name = rememberedName(c);
  ctx.setTitle?.(name);
  const first = Number.isInteger(raw.fingerprint_steps) && raw.fingerprint_steps > 0 ? raw.fingerprint_steps : 0;
  const listed = Math.min(REMEMBERED, visits.length);
  mount(root,
    pageHead({
      crumbs: [['Campaigns', href('campaigns')], [name, null]],
      title: `${plural(c.sourceCount, 'source')} took the same first ${first ? plural(first, 'step') : 'steps'} since ${sinceDay(c.firstSeen)}`,
      lead: [sevChip(c.maxSeverity), h('span', null, `${plural(c.sessionCount, 'visit')} on ${surfacesText(c.sensorKinds)}. Last seen ${formatRelative(c.lastSeen)}.`), h('span', { class: 'page-head__qual' }, ' Similar steps, not proof of one operator.')],
      about: [
        ['What it does not say', 'Shared behaviour is not proof of a shared operator. Public tools and copied playbooks produce identical steps; NAT and relays can make one actor look like many sources.'],
        c.caveats.length ? ['Limits the server states', h('ul', { class: 'plain-list' }, c.caveats.map((t) => h('li', null, t)))] : null,
        ...memoryNotes(mem),
      ].filter(Boolean),
    }),
    h('section', { class: ['area', 'gone'], 'aria-labelledby': 'gone-title' },
      h('div', { class: 'area__head' }, h('h2', { id: 'gone-title' }, 'Its steps can no longer be shown')),
      h('p', null, 'At most one address with these steps is left in the events the console reads. Still known is who took them, when, how severe it was and how each visit read. The steps were never kept, only a digest to recognise them by.')),
    strip(raw, mem),
    h('div', { class: 'story-layout' },
      h('section', { class: ['area', 'area--list'], 'aria-labelledby': 'visits-title' },
        h('div', { class: 'area__head' }, h('h2', { id: 'visits-title' }, 'Visits')),
        h('ol', { class: 'vrows' }, visits.slice(0, REMEMBERED).map((v) => h('li', { class: 'vrow', 'data-visit-row': '' }, h('a', { class: 'vrow__link', href: v.id ? sessionHref(v.id) : href('sources', v.source) },
          trackGlyph(v), h('span', { class: 'vrow__main' }, h('span', { class: 'vrow__src' }, evidence(v.source, { max: 40 })), h('span', { class: 'vrow__facts' }, `${readingOf(v).short}, ${visitBrief(v)}`)),
          h('span', { class: 'vrow__side' }, sevChip(v.max_severity), h('span', { class: 'vrow__when', title: formatDateTime(v.last_seen) }, formatRelative(v.last_seen))))))),
        c.sessionCount > listed ? h('p', { class: ['note', 'vrows__foot'] }, `The newest ${formatCount(listed)} of ${formatCount(c.sessionCount)}.`) : null),
      h('div', { class: 'story-side' },
        side('How they read', mixView(raw.automation_counts), h('p', { class: 'note' }, 'A reading, not a verdict.')),
        c.sources.length ? side(`The ${plural(c.sourceCount, 'source')}`, sourceChips(c.sources, { total: c.sourceCount, max: 20 })) : null,
        c.ruleIds.length ? side('Rules found in at least one visit', h('p', { class: 'chip-row' }, c.ruleIds.map((r) => chip(r, { mono: true })))) : null,
        side('Details', kv([
          ['Events', c.eventCount === null ? '—' : formatCount(c.eventCount)],
          ['First seen', timeEl(c.firstSeen)],
          raw.memory?.shared_since ? ['Shared since', h('span', { title: 'When a second address took the same steps' }, timeEl(raw.memory.shared_since))] : null,
          ['Last seen', timeEl(c.lastSeen)],
          ['Campaign id', copyable(c.id, { label: 'campaign id' })],
        ])))));
}

export default {
  title: 'Campaign',
  async render(root, ctx) {
    const id = ctx.route.params.id;
    if (!isCampaignId(id)) throw new Error('invalid campaign id');
    let raw;
    try {
      raw = await ctx.api.campaign(id, { signal: ctx.signal });
    } catch (err) {
      if (err?.code !== 'not_found') throw err;
      mount(root,
        pageHead({ crumbs: [['Campaigns', href('campaigns')], ['Campaign', null]], title: 'Campaign not found' }),
        h('div', { class: 'area' }, empty('It is not in the current comparison', 'Campaigns are worked out again from the newest events, so one can disappear when its visits age out or the process restarts.', h('a', { class: ['btn', 'btn--primary'], href: href('campaigns') }, 'All campaigns'), { art: true })));
      return;
    }
    const c = normalizeCampaign(raw);
    const mem = readMemory(raw.visitor_memory);
    const old = mem && raw.memory && typeof raw.memory === 'object' ? raw.memory : null;
    if (old && raw.figures_from === 'memory') { rememberedCampaign(root, ctx, raw, c, mem); return; }
    ctx.setTitle?.(c.label || `${plural(c.sourceCount, 'source')}`);
    const span = spanText(c.firstSeen, c.lastSeen);
    const n = c.steps.length;
    const shared = sharedSteps(raw, c);
    let list = null;
    const view = n ? playbookView(c, { sessionHref, onStep: (i, on) => list?.childNodes[i]?.classList.toggle('is-hot', on) }) : null;
    if (view) list = stepsInWords(c, view);
    const score = campaignScoreView(c, { sessionHref });
    const print = h('button', { class: 'btn', type: 'button' }, 'Print');
    print.addEventListener('click', () => globalThis.print?.());
    // Round 8: open a case with the member events attached. Only a server
    // that sends the member event sample has the route.
    let investigate = null;
    if (ctx.can('investigations.write') && Array.isArray(raw?.event_ids_sample)) {
      investigate = h('button', { class: ['btn', 'btn--primary'], type: 'button' }, 'Open a case');
      investigate.addEventListener('click', () => openInvestigationFrom(ctx, { kind: 'campaign', id: c.id, label: c.label, eventCount: c.eventCount, maxSeverity: c.maxSeverity }));
    }
    // The server names twenty sources and fifty visits; between them more of
    // the sources are known.
    const named = [...new Set([...c.sources, ...c.sessions.map((s) => s.source).filter((x) => typeof x === 'string' && x)])];
    // The drawing names its sources; the list is for those it does not reach.
    const drawnSources = new Set(view?.rows ? c.sessions.map((s) => s.source) : []);

    mount(root,
      pageHead({
        crumbs: [['Campaigns', href('campaigns')], [c.label ? evidence(c.label, { max: 60 }) : 'Campaign', null]],
        title: `${plural(c.sourceCount, 'source')} took the same ${shared ? plural(shared, 'step') : 'route'}`,
        lead: [sevChip(c.maxSeverity), h('span', null, `${plural(c.sessionCount, 'visit')} on ${surfacesText(c.sensorKinds)}${span ? `, ${span}` : ''}. Last seen ${formatRelative(c.lastSeen)}.`), h('span', { class: 'page-head__qual' }, ' Similar steps, not proof of one operator.')],
        actions: [investigate, downloadMenu(ctx, { label: 'Get the addresses', scope: { campaign: c.id }, covers: `all ${plural(c.sourceCount, 'source')} of this campaign` }), print],
        about: [
          ['What it does not say', 'Shared behaviour is not proof of a shared operator. Public tools and copied playbooks produce identical steps; NAT and relays can make one actor look like many sources. A source key is an address as recorded, not an identity.'],
          c.caveats.length ? ['Limits the server states', h('ul', { class: 'plain-list' }, c.caveats.map((t) => h('li', null, t)))] : null,
          ...(old ? memoryNotes(mem) : []),
          ['The steps', 'Normalised from what was sent: request templates, tool names, command classes. They are shown as evidence.'],
          Number.isInteger(raw?.fingerprint_steps) && raw.fingerprint_steps > 0 ? ['How it was found', `The server compared the first ${plural(raw.fingerprint_steps, 'step')} of every visit, and these were the same. What came after is counted, not required.`] : null,
          ['How long it stays', 'A campaign is worked out on request from the newest events. Its id and its members can change as visits age out.'],
          raw?.bounds ? ['What it is built from', boundsNote(raw.bounds)] : null,
        ],
      }),
      old && raw.before_sample === true ? sinceThen(raw, old, mem) : null,
      view ? view.el : h('div', { class: 'area' }, empty('The server sent no steps for this campaign', '', null, { icon: 'campaign' })),
      h('div', { class: 'story-layout' },
        h('section', { class: 'area', 'aria-labelledby': 'steps-title' },
          h('div', { class: 'area__head' }, h('h2', { id: 'steps-title' }, 'The steps'), h('span', { class: 'note' }, c.stepsTruncated ? `The first ${formatCount(n)} only.` : stepsSentence(c, shared))),
          list || h('p', { class: 'quiet' }, 'Not reported.'),
          score ? h('details', { class: ['fold', 'route-table'] }, h('summary', null, 'Every visit and step as a table'), score) : null),
        h('div', { class: 'story-side' },
          side('How they read', mixView(raw?.automation_counts), h('p', { class: 'note' }, 'A reading, not a verdict.')),
          sharedSide(raw, c),
          c.sources.every((x) => drawnSources.has(x)) && c.sourceCount <= drawnSources.size ? null : side(`The ${plural(c.sourceCount, 'source')}`, sourceChips(named, { total: c.sourceCount, max: 20 }), c.sourceCount > 20 ? h('p', { class: 'note' }, 'The address list has all of them.') : null),
          side('Details', kv([
            ['Events', c.eventCount === null ? '—' : formatCount(c.eventCount)],
            ['First seen', timeEl(c.firstSeen)],
            ['Last seen', h('span', { title: formatDateTime(c.lastSeen) }, timeEl(c.lastSeen))],
            ['Campaign id', copyable(c.id, { label: 'campaign id' })],
          ])))));
  },
};
