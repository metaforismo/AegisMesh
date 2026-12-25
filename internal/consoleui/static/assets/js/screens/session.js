// One visit, read as a story (GET /sessions/{id}): the title says what it
// did, the drawing shows it step by step, and the list under it says each
// step in words. How it reads comes right after the drawing, with what the
// reading rests on, so a phone does not put it under every step; beside the
// list are the signals, its pace, the related techniques and the files.
// The source's other visits and the open cases that already hold this one
// are said near the top: without them a reader opens the same case twice.
//
// Everything received (the source key, summaries) is evidence text. Stages
// say which rules fired, not what anyone meant; the reading is a reading.

import { h, mount } from '../lib/dom.js';
import { href, withQuery, isEventId, isSessionId } from '../lib/route.js';
import { formatCount, formatDateTime, formatNumber, formatRelative } from '../lib/format.js';
import { eventKey, parseEventKey, isNodeId } from '../lib/origin.js';
import { moveIndex, isTypingTarget } from '../lib/keys.js';
import { cadence as gapBins } from '../lib/cadence.js';
import { formatDurationMs, regularityText, boundsNote, evidenceMeta } from '../lib/story.js';
import { pageHead, kv, sevChip, evidence, scopeChip, chip, errorState, copyable } from '../ui/components.js';
import { frameworkChips } from '../ui/story.js';
import { sessionTrackView, trackKey, trackGlyph } from '../ui/track.js';
import { seenNote } from '../ui/memory.js';
import { historyStrip } from '../ui/history.js';
import { readMemory, visitSeen, visitPlace, rememberedVisits, memoryNotes } from '../lib/memory.js';
import { classificationMeta } from '../lib/taxonomy.js';
import { keyOfEntry, readingLine, mixedView, containedView, plantedLine, observationList, stepList, stageLabel, surfaceChips } from '../ui/visit.js';
import { downloadActions } from '../ui/downloads.js';
import { visitCaseActions, visitCaseLine } from '../ui/open-investigation.js';
import { scopeMeta } from '../lib/address.js';
import { ruleChips, notFoundInTenant } from './shared.js';
import { createDrawer } from '../ui/event-drawer.js';
import { renderEventDetail } from './event.js';
import { tenantInfo } from '../lib/tenant.js';
import { actorProfileView, signalNotes } from '../ui/insight.js';
import { clientName, isCampaignId, plural } from '../lib/insight.js';
import { storyAnswer, surfacesText, visitCountsText, visitBrief, readingOf, tellingClause } from '../lib/visit.js';

const side = (title, ...body) => h('section', { class: 'side' }, h('h2', null, title), body);

// This visit took the same steps as others: one line, with the campaign's
// own label once it answers.
function campaignLine(ctx, d) {
  if (!isCampaignId(d.campaign_id)) return null;
  const label = h('span', null, 'Part of a campaign: other sources took the same steps.');
  ctx.api.campaign?.(d.campaign_id, { signal: ctx.signal }).then((c) => {
    if (c && typeof c === 'object' && Number(c.source_count) > 1) mount(label, `Part of a campaign: ${plural(Number(c.source_count), 'source')} took the same steps`, typeof c.label === 'string' && c.label ? [': ', evidence(c.label, { max: 80 })] : null, '. Similar steps are not proof of one operator.');
  }).catch(() => {});
  return h('p', { class: 'joined' }, label, h('a', { href: href('campaigns', d.campaign_id) }, 'Compare them'));
}

// The same source's other visits: how many, how severe, and the newest ones.
const OTHERS = 3;
const otherRow = (v, d) => {
  const body = [trackGlyph(v), h('span', null, h('strong', { title: formatDateTime(v.last_seen) }, whenBeside(v, d)), h('span', { class: 'note' }, `${[tellingClause(v.rule_ids), readingOf(v).short, visitBrief(v)].filter(Boolean).join(', ')}`)), sevChip(v.max_severity)];
  return h('li', { 'data-visit-row': '' }, isSessionId(v.id) ? h('a', { class: 'dgroup__visit', href: href('sessions', v.id) }, body) : h('span', { class: 'dgroup__visit', title: 'Remembered as a summary: its steps can no longer be read here' }, body));
};

// Where this visit stands among all that are remembered, drawn over the time
// the memory covers. The memory includes the visits the console still holds.
function history(d, mem) {
  const place = visitPlace(d.visitor);
  if (!mem || !place) return null;
  const all = rememberedVisits(d.memory, d.source);
  const isThis = (v) => v.id === d.id || (Date.parse(v.first_seen) <= Date.parse(d.last_seen) && Date.parse(v.last_seen) >= Date.parse(d.first_seen));
  const others = all.filter((v) => !isThis(v));
  const n = Number(d.visitor.visits);
  const more = [others.length > OTHERS ? `The newest ${OTHERS} are listed.` : '', n > all.length ? `Of the first ${plural(n - all.length, 'visit')} only the number is kept.` : ''].filter(Boolean).join(' ');
  return h('section', { class: 'others', 'aria-labelledby': 'others-title' },
    h('div', { class: 'area__head' }, h('h2', { id: 'others-title' }, place), h('a', { href: href('sources', d.source) }, 'Everything it did')),
    historyStrip(all, { start: mem.countingSince || mem.since, first: d.memory?.first_seen, isThis }),
    h('ul', { class: 'others__list' }, others.slice(0, OTHERS).map((v) => otherRow(v, d))),
    more ? h('p', { class: 'note' }, more) : null);
}

function otherVisits(d) {
  const o = d.other_visits;
  const list = (Array.isArray(o?.visits) ? o.visits : []).filter((v) => isSessionId(v?.id));
  const n = Number(o?.count) || list.length;
  if (!n) return null;
  return h('section', { class: 'others', 'aria-labelledby': 'others-title' },
    h('div', { class: 'area__head' }, h('h2', { id: 'others-title' }, n === 1 ? 'It made one other visit' : `It made ${formatCount(n)} other visits`), h('a', { href: href('sources', d.source) }, 'Everything it did')),
    h('ul', { class: 'others__list' }, list.slice(0, OTHERS).map((v) => otherRow(v, d))),
    n > OTHERS ? h('p', { class: 'note' }, `The newest ${OTHERS} are listed.`) : null);
}
// "6.4 h earlier" or "2 h later": beside this visit, not beside now.
function whenBeside(v, d) {
  const before = Date.parse(d.first_seen) - Date.parse(v.last_seen);
  const after = Date.parse(v.first_seen) - Date.parse(d.last_seen);
  return before >= 0 ? `${formatDurationMs(before)} earlier` : after >= 0 ? `${formatDurationMs(after)} later` : formatRelative(v.last_seen);
}

function paceView(d) {
  const c = d.cadence || {};
  // Signals carry the time AegisMesh wrote them, not a pace of the visitor's.
  const bins = gapBins((d.timeline || []).filter((e) => e.classification !== 'correlation_signal').map((e) => e.time));
  const max = Math.max(1, ...bins.bins.map((b) => b.count));
  return [
    h('dl', { class: 'facts' },
      [['Typical gap', formatDurationMs(c.median_gap_ms)], ['Shortest', formatDurationMs(c.min_gap_ms)], ['Events a minute', Number.isFinite(c.events_per_minute) ? formatNumber(c.events_per_minute) : '—'], ['Steady gaps', regularityText(c)]]
        .map(([k, v]) => h('div', null, h('dt', null, k), h('dd', null, v)))),
    bins.gaps ? h('ol', { class: 'cadence', 'aria-label': 'Gaps in each range' }, bins.bins.map((b, i) => {
      const fill = h('span', { class: 'cadence__fill' });
      fill.style.transform = `scaleY(${(b.count / max).toFixed(4)})`;
      return h('li', { class: ['cadence__col', i === bins.peak ? 'is-peak' : ''] },
        h('span', { class: 'cadence__bar', 'aria-hidden': 'true' }, fill),
        h('span', { class: 'cadence__count' }, formatCount(b.count)),
        h('span', { class: 'cadence__label' }, b.label));
    })) : null,
    h('p', { class: 'note' }, `Measured between ${Number.isInteger(c.interactions) ? plural(c.interactions, 'thing', 'things') : 'the things'} it did, without what AegisMesh wrote about them.${d.actor?.mixed ? ' The parts of this visit differ, so this is a mix of their paces.' : ''}${d.timeline_truncated && bins.gaps ? ` The bars cover the first ${formatCount(bins.events)}.` : ''}`)];
}

export default {
  title: 'Visit',
  async render(root, ctx) {
    const id = ctx.route.params.id;
    if (!isSessionId(id)) throw new Error('invalid session id');
    const d = await ctx.api.attackSession(id, { signal: ctx.signal });
    let route = ctx.route;
    const timeline = Array.isArray(d.timeline) ? d.timeline : [];
    const keys = timeline.filter((e) => isEventId(e.event_id)).map(keyOfEntry);
    const rowHref = (key) => {
      const { id: evId, node } = parseEventKey(key);
      return withQuery(route, { event: evId, event_node: node });
    };
    // The drawing and the list point at the same step.
    const storySlot = h('div', { class: 'story-wrap' });
    const track = sessionTrackView(d, {
      stageLabel,
      stepHref: (ev) => rowHref(keyOfEntry(ev)),
      onHot: (i, on) => storySlot.querySelector(`[data-key="${keyOfEntry(timeline[i])}"]`)?.classList.toggle('is-hot', on),
    });
    storySlot.append(stepList(d, { rowHref, onHot: track.hot }));

    // ---- Event side panel (shared with Events) -------------------------------
    let drawer = null;
    let openKey = '';
    let ctl = null;
    let pushed = false;
    // Closing gives the focus back to the place the event was opened from.
    let fromDrawing = false;
    const inDrawing = (el) => Boolean(el?.closest?.('.visit__step'));
    const mark = (key) => {
      for (const el of storySlot.querySelectorAll('.story__event.is-open')) el.classList.remove('is-open');
      if (key) storySlot.querySelector(`.story__event[data-key="${key}"]`)?.classList.add('is-open');
    };
    const close = () => {
      if (pushed) history.back();
      else location.replace(withQuery(route, { event: '', event_node: '' }));
    };
    const step = (delta) => {
      const i = keys.indexOf(openKey);
      const j = moveIndex(i, delta, keys.length);
      if (j >= 0 && j !== i) location.replace(rowHref(keys[j]));
    };
    const open = async (key) => {
      if (!drawer) drawer = createDrawer({ onRequestClose: close, onStep: step, onFull: (e) => { e.preventDefault(); const k = parseEventKey(openKey); location.hash = k.node ? href('events', k.id, { node: k.node }) : href('events', k.id); } });
      if (!drawer.dialog.open) { fromDrawing = inDrawing(document.activeElement); drawer.dialog.showModal(); drawer.focusTitle(); }
      if (key === openKey) return;
      openKey = key;
      mark(key);
      drawer.setNav({ index: keys.indexOf(key), count: keys.length, id: key });
      ctl?.abort();
      ctl = new AbortController();
      const signal = ctl.signal;
      try {
        const next = h('div');
        const ref = parseEventKey(key);
        await renderEventDetail(next, ctx, ref.id, { node: ref.node, inDrawer: true, signal });
        if (signal.aborted) return;
        next.querySelector('#page-title')?.setAttribute('id', 'drawer-event-title');
        mount(drawer.body, ...next.childNodes);
        drawer.scroll.scrollTop = 0;
      } catch (err) {
        if (signal.aborted || err?.name === 'AbortError') return;
        const t = tenantInfo(ctx.session);
        mount(drawer.body, h('div', { class: 'panel' }, err?.code === 'not_found' && t.show ? notFoundInTenant(t) : errorState(err)));
      }
    };
    const shut = () => {
      const last = openKey;
      ctl?.abort();
      openKey = '';
      pushed = false;
      mark('');
      if (drawer?.dialog.open) {
        drawer.dialog.close();
        const drawn = fromDrawing && last ? track.el.querySelectorAll('.visit__step')[timeline.findIndex((e) => keyOfEntry(e) === last)] : null;
        if (drawn) drawn.focus({ preventScroll: true });
        else if (last) storySlot.querySelector(`.story__summary[data-key="${last}"]`)?.focus({ preventScroll: true });
      }
    };
    const sync = (r) => {
      route = r;
      const evId = r.query.event;
      const node = r.query.event_node;
      if (isEventId(evId)) open(isNodeId(node) ? eventKey({ id: evId, node: { id: node } }) : evId);
      else shut();
    };
    storySlot.addEventListener('click', (e) => {
      if (e.metaKey || e.ctrlKey || e.shiftKey) return;
      if (e.target.closest?.('[data-row-link]')) { pushed = true; return; }
      if (e.target.closest?.('a, button')) return;
      if (String(getSelection?.() ?? '')) return;
      e.target.closest?.('.story__event')?.querySelector('[data-row-link]')?.click();
    });
    // j/k step through the story; Enter on a focused summary opens it.
    const onKey = (e) => {
      if (e.defaultPrevented || e.metaKey || e.ctrlKey || e.altKey || isTypingTarget(e.target)) return;
      if (drawer?.dialog.open) {
        if (e.key === 'j' || e.key === 'k') { e.preventDefault(); step(e.key === 'j' ? 1 : -1); }
        return;
      }
      if (document.querySelector('dialog[open]')) return;
      if (e.key !== 'j' && e.key !== 'k') return;
      const links = [...storySlot.querySelectorAll('[data-row-link]')];
      if (!links.length) return;
      e.preventDefault();
      const i = links.indexOf(document.activeElement);
      const j = moveIndex(i, e.key === 'j' ? 1 : -1, links.length);
      links[j < 0 ? 0 : j]?.focus();
      links[j < 0 ? 0 : j]?.scrollIntoView({ block: 'nearest' });
    };
    document.addEventListener('keydown', onKey);

    // ---- Actions ---------------------------------------------------------------
    const total = Number(d.event_count) || timeline.length;
    const answer = storyAnswer(d);
    const mem = readMemory(d.visitor_memory);
    const observations = observationList(d);
    const profile = actorProfileView(d.actor, { lead: false });
    ctx.setTitle?.(String(d.source ?? ''));
    mount(root,
      pageHead({
        crumbs: [['Visits', href('sessions')], [evidence(d.source, { max: 28 }), href('sources', d.source)], ['Visit', null]],
        title: timeline.length ? answer.map((s) => (s.t === 'ev' ? evidence(s.v, { max: 80 }) : s.v)) : 'This visit can no longer be read here',
        lead: [sevChip(d.max_severity), scopeChip(scopeMeta(d.source)), h('span', null, `${visitCountsText(d, surfacesText(d.sensor_kinds))}. Last seen ${formatRelative(d.last_seen)}.`), seenNote(visitSeen(d.visitor, mem))],
        about: [
          ['Who this is', 'The source is an address as the decoys recorded it, not a verified identity. NAT and proxies can combine several people in one.'],
          scopeMeta(d.source) ? [scopeMeta(d.source).label, scopeMeta(d.source).title] : null,
          ...memoryNotes(mem),
          ['How to read the reading', 'It is drawn from pace and from the rules that fired. Rules’ own signals are left out of the pace, because their timestamps are generated. It does not say who or what is behind the visit, or that anything succeeded.'],
          ...signalNotes(d.actor),
          ...(d.actor ? [] : (d.automation?.evidence || []).map((o) => { const m = evidenceMeta(o?.code); return m.text ? [m.title, m.text] : null; })),
          ['Steady gaps', 'The share of gaps within a quarter of the typical one. The typical gap is the upper median. Zero gaps can be clock precision, not speed.'],
          ['Files', 'Made on request, and every download is recorded. AegisMesh applies nothing and sends nothing anywhere. The severity in an event file is the rule’s, not an incident rating.'],
          ['What it is built from', boundsNote(d.bounds)],
          ['Its address', 'The id comes from the first event still held. It can change when that event ages out or the process restarts.'],
        ],
        actions: [visitCaseActions(ctx, d), h('a', { class: 'btn', href: href('events', { source: d.source }) }, 'All its events')],
      }),
      h('section', { class: 'story-draw', 'aria-label': 'The visit, drawn' },
        track.el,
        h('div', { class: 'field__bar' },
          h('p', { class: 'field__note' }, d.timeline_truncated ? `First ${formatCount(timeline.length)} of ${formatCount(total)} events drawn. ` : null, 'Ringed steps matched a rule. Short gaps are stretched and long ones cut.'),
          h('div', { class: 'field__tools' }, trackKey()))),
      h('section', { class: 'reads', 'aria-labelledby': 'reads-title' }, h('h2', { id: 'reads-title', class: 'visually-hidden' }, 'How it reads'), mixedView(d), readingLine(d), plantedLine(d)),
      visitCaseLine(d),
      campaignLine(ctx, d),
      containedView(d),
      // Where the memory cannot place it, the visits still at hand are named.
      history(d, mem) || otherVisits(d),
      h('div', { class: 'story-layout' },
        h('section', { class: 'area', 'aria-labelledby': 'steps-title' },
          h('div', { class: 'area__head' }, h('h2', { id: 'steps-title' }, 'Step by step')),
          storySlot),
        h('div', { class: 'story-side' },
          profile || observations ? side('Behind the reading', profile, profile ? null : observations) : null,
          side('Pace', paceView(d)),
          side('Related techniques', h('p', { class: 'note' }, 'Related by rules, not proven used.'), frameworkChips(d.frameworks), h('p', { class: 'side__rules' }, ruleChips(d.rule_ids, undefined, { max: 12 }))),
          side('Take it with you', downloadActions(ctx, { scope: { session: d.id }, report: () => ctx.api.sessionReport(d.id), covers: 'this visit', source: d.source })),
          side('Details', kv([
            ['First seen', formatDateTime(d.first_seen)],
            ['Last seen', formatDateTime(d.last_seen)],
            ['Decoys', h('span', { class: 'chip-row' }, surfaceChips(d), d.sensors_truncated ? chip('more not listed') : null)],
            ['Events', h('span', { class: 'chip-row' }, Object.entries(d.classification_counts || {}).map(([k, v]) => chip(`${v} ${classificationMeta(k).label.toLowerCase()}`)))],
            Array.isArray(d.client_families) && d.client_families.length ? ['Called itself', h('span', { title: 'What its software claimed in its requests. Any client can claim to be another.' }, d.client_families.map((f) => clientName(String(f))).join(', '))] : null,
            ['Visit id', copyable(d.id, { label: 'visit id', display: `${String(d.id).slice(0, 12)}…` })],
          ])))));

    return {
      cleanup() {
        document.removeEventListener('keydown', onKey);
        ctl?.abort();
        if (drawer) {
          if (drawer.dialog.open) drawer.dialog.close();
          drawer.dialog.remove();
        }
      },
      update: sync,
      mounted: () => sync(route),
    };
  },
};
