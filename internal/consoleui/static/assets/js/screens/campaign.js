// One campaign: the drawing is the page. The shared route runs across the
// surfaces it used, and every visit stands under it on the same steps, so who
// skipped what, and who was slower, is seen rather than read. Below: the
// steps in words, and what the visits have in common. Never attribution.

import { h, mount } from '../lib/dom.js';
import { href } from '../lib/route.js';
import { formatCount, formatDateTime, formatRelative } from '../lib/format.js';
import { normalizeCampaign, basisText, spanText, plural, listJoin, isCampaignId } from '../lib/insight.js';
import { surfaceName, surfacesText } from '../lib/visit.js';
import { stageMeta, boundsNote } from '../lib/story.js';
import { pageHead, kv, sevChip, evidence, timeEl, empty, copyable, chip } from '../ui/components.js';
import { mixView, campaignScoreView, sourceChips } from '../ui/insight.js';
import { playbookView } from '../ui/playbook.js';
import { openInvestigationFrom } from '../ui/open-investigation.js';

const sessionHref = (id) => href('sessions', id);
const side = (title, ...body) => h('section', { class: 'side' }, h('h2', null, title), body);

// How many steps every member shares: what the server matched them on, else
// the steps it counted for every visit. Later steps are drawn, not claimed.
export function sharedSteps(raw, c) {
  if (Number.isInteger(raw?.fingerprint_steps) && raw.fingerprint_steps > 0) return raw.fingerprint_steps;
  const every = c.steps.filter((s) => s.sessions !== null && s.sessions >= c.sessionCount).length;
  return every || c.steps.length;
}

function stepsInWords(c, view) {
  const list = h('ol', { class: 'steps' }, c.steps.map((s, i) => {
    const n = s.sessions;
    const li = h('li', { class: 'step' },
      h('span', { class: 'step__n' }, String(i + 1)),
      h('span', { class: 'step__mark', 'aria-hidden': 'true' }, h('span', { class: ['rdot', n !== null && c.sessionCount && n < c.sessionCount ? 'rdot--some' : ''] })),
      h('div', { class: 'step__body' }, evidence(s.shape || 'step', { max: 120 }), h('span', { class: 'step__meta' }, h('span', null, surfaceName(s.kind)), s.stage ? h('span', { title: stageMeta(s.stage).hint || null }, stageMeta(s.stage).label) : null)),
      h('span', { class: 'step__when' }, n === null ? 'Not counted' : n >= c.sessionCount ? 'Every visit' : `${formatCount(n)} of ${formatCount(c.sessionCount)} visits`));
    li.addEventListener('pointerenter', () => view.hot(i, true));
    li.addEventListener('pointerleave', () => view.hot(i, false));
    return li;
  }));
  return list;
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
        h('div', { class: 'area' }, empty('It is not in the current comparison', 'Campaigns are worked out again from the newest events, so an id can disappear when its visits age out or the process restarts.', h('a', { class: ['btn', 'btn--primary'], href: href('campaigns') }, 'All campaigns'), { art: true })));
      return;
    }
    const c = normalizeCampaign(raw);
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
      investigate = h('button', { class: ['btn', 'btn--primary'], type: 'button' }, 'Open an investigation');
      investigate.addEventListener('click', () => openInvestigationFrom(ctx, { kind: 'campaign', id: c.id, label: c.label, eventCount: c.eventCount, maxSeverity: c.maxSeverity }));
    }
    // The drawing names its sources; the list is for those it does not reach.
    const drawnSources = new Set(view?.rows ? c.sessions.map((s) => s.source) : []);
    const kinds = c.sensorKinds.filter((k) => k !== 'correlation');

    mount(root,
      pageHead({
        crumbs: [['Campaigns', href('campaigns')], [c.label ? evidence(c.label, { max: 60 }) : 'Campaign', null]],
        title: `${plural(c.sourceCount, 'source')} took the same ${shared ? plural(shared, 'step') : 'route'}`,
        lead: [sevChip(c.maxSeverity), h('span', null, `${plural(c.sessionCount, 'visit')} on ${surfacesText(kinds)}${span ? `, ${span}` : ''}. Last seen ${formatRelative(c.lastSeen)}.`), h('span', { class: 'page-head__qual' }, ' Similar steps, not proof of one operator.')],
        actions: [investigate, print],
        about: [
          ['What it does not say', 'Shared behaviour is not proof of a shared operator. Public tools and copied playbooks produce identical steps; NAT and relays can make one actor look like many sources. A source key is an address as recorded, not an identity.'],
          ...c.caveats.map((t) => ['From the server', t]),
          ['The steps', 'Normalised from what was sent: request templates, tool names, command classes. They are shown as evidence.'],
          ['How long it stays', 'A campaign is worked out on request from the newest indexed events. Its id and its members can change as visits age out.'],
          raw?.bounds ? ['What it is built from', boundsNote(raw.bounds)] : null,
        ],
      }),
      view ? view.el : h('div', { class: 'area' }, empty('The server sent no steps for this campaign', '', null, { icon: 'campaign' })),
      h('div', { class: 'story-layout' },
        h('section', { class: 'area', 'aria-labelledby': 'steps-title' },
          h('div', { class: 'area__head' }, h('h2', { id: 'steps-title' }, 'The steps'), c.stepsTruncated ? h('span', { class: 'note' }, `First ${formatCount(n)} shared steps only.`) : null),
          list || h('p', { class: 'quiet' }, 'Not reported.'),
          score ? h('details', { class: ['fold', 'route-table'] }, h('summary', null, 'Every visit and step as a table'), score) : null),
        h('div', { class: 'story-side' },
          side('How they read', mixView(raw?.automation_counts), h('p', { class: 'note' }, 'A reading, not a verdict.')),
          side('What they share', c.basis.length ? h('p', null, `${listJoin(c.basis.map(basisText)).replace(/^./, (x) => x.toUpperCase())}.`) : h('p', { class: 'quiet' }, 'The server did not say.'),
            c.ruleIds.length ? h('p', { class: 'chip-row' }, c.ruleIds.map((r) => h('a', { class: 'rule-link', href: href('events', { rule: r }), title: `Events citing ${r}` }, chip(r, { mono: true })))) : null,
            // Client families the members announced: received names.
            Array.isArray(raw?.client_families) && raw.client_families.length ? h('p', { class: 'chip-row' }, raw.client_families.slice(0, 8).map((f) => evidence(String(f), { max: 32 }))) : null),
          c.sources.every((x) => drawnSources.has(x)) && c.sourceCount <= drawnSources.size ? null : side('Sources', sourceChips(c.sources, { total: c.sourceCount, truncated: c.sourcesTruncated, max: 20 })),
          side('Details', kv([
            ['Events', c.eventCount === null ? '—' : formatCount(c.eventCount)],
            ['First seen', timeEl(c.firstSeen)],
            ['Last seen', h('span', { title: formatDateTime(c.lastSeen) }, timeEl(c.lastSeen))],
            ['Campaign id', copyable(c.id, { label: 'campaign id' })],
          ])))));
  },
};
