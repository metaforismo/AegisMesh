// Pieces of one visit shared by the sessions list (the pane beside it) and
// the story page: the key steps, the step list, and the way a visit reads.
// Every received string stays evidence.

import { h } from '../lib/dom.js';
import { href, isEventId } from '../lib/route.js';
import { formatClock, formatCount, formatDateTime, zoneLabel } from '../lib/format.js';
import { eventKey } from '../lib/origin.js';
import { storyItems, stageMeta, formatDurationMs, assessmentOf, evidenceMeta } from '../lib/story.js';
import { actorProfile, basisWords, clientName, isCampaignId, plural } from '../lib/insight.js';
import { readingOf, tellingClause, plantedIds } from '../lib/visit.js';
import { decoysOf } from '../lib/taxonomy.js';
import { pauseMs, visitParts } from '../lib/track.js';
import { eventSummary, glyph, chip, empty } from './components.js';
import { ruleChips } from '../screens/shared.js';

export const keyOfEntry = (e) => eventKey({ id: e.event_id, node: e.node_id && e.node_id !== 'local' ? { id: e.node_id } : undefined });

// Milliseconds matter at sub-second pace.
export function clockMs(t) {
  const n = Date.parse(t);
  if (!Number.isFinite(n)) return formatClock(t);
  return `${formatClock(t)}.${String(new Date(n).getUTCMilliseconds()).padStart(3, '0')}`;
}

export const stageLabel = (s) => stageMeta(s).label;

// How the visit reads and what that rests on, in one sentence. The server
// names the signals (`actor.basis`); a server that does not is quoted for
// its own summary instead.
export function readingLine(d) {
  const r = readingOf(d);
  const p = actorProfile(d?.actor);
  // The parts of a mixed visit are read first (mixedView); this is the whole.
  if (r.mixed) return h('p', { class: 'reading' }, `Taken as one visit, ${r.key === 'plain' ? 'it has no clear reading' : `it ${r.whole.replace(/^R/, 'r')}${p?.basis ? `, because ${p.basis}` : ''}`}. `, h('span', { class: 'muted' }, `${p?.tally ? `${p.tally}; a` : 'A'} reading, not a verdict.`));
  if (p) {
    const why = p.basis ? [`${r.phrase}, because ${p.basis}. `] : r.key === 'plain' ? 'No clear reading: the signs are too few, or point both ways. ' : [`${r.phrase}. `, p.summary && !Array.isArray(d?.actor?.basis) ? `${p.summary} ` : null];
    return h('p', { class: 'reading' }, h('strong', null, why), h('span', { class: 'muted' }, `${p.tally}; a reading, not a verdict.`));
  }
  const a = assessmentOf(d?.automation);
  return h('p', { class: 'reading' }, h('strong', null, `${a.label}. `), h('span', { class: 'muted' }, `${a.observations} observation${a.observations === 1 ? '' : 's'}; a reading, not a verdict.`));
}

// A visit whose client changed what it called itself: said as the fact it is,
// then each part with its own pace and reading. Who was behind them cannot be
// told from here, and it says so.
const PARTS = 4;
const partSteps = (p, i) => (p.start < 0 ? `Part ${i + 1}` : p.end < 0 ? `From step ${formatCount(p.start + 1)}` : p.end === p.start ? `Step ${formatCount(p.start + 1)}` : `Steps ${formatCount(p.start + 1)} to ${formatCount(p.end + 1)}`);
const partPace = (p) => {
  const span = Date.parse(p.last) - Date.parse(p.first);
  return [span > 0 ? formatDurationMs(span) : '', Number.isFinite(p.cadence.median_gap_ms) && p.cadence.interactions > 2 ? `typical gap ${formatDurationMs(p.cadence.median_gap_ms)}` : ''].filter(Boolean).join(', ');
};
function partReading(p) {
  if (!p.reading) return 'Too short to read alone';
  const r = readingOf({ actor: { ...p.reading, mixed: false } });
  const why = basisWords(p.reading);
  return `${r.phrase}${why && r.key !== 'plain' ? `, because ${why}` : ''}`;
}
// "changed once, after 6.5 min of quiet" or "changed 7 times, among 4 kinds".
export function changeWords(v) {
  const kinds = new Set(v.parts.map((p) => p.client)).size;
  const gap = v.parts[1].gap;
  if (v.changes === 1) return `The kind of client changed once${gap === null ? '' : gap >= 30e3 ? `, after ${formatDurationMs(gap)} of quiet` : `, ${formatDurationMs(gap)} after the step before`}.`;
  return `The kind of client changed ${formatCount(v.changes)} times, among ${v.truncated ? 'at least ' : ''}${kinds} kinds.`;
}
export function mixedView(d) {
  const v = visitParts(d);
  if (!v) return null;
  const list = h('ol', { class: 'parts', 'aria-label': 'The parts of this visit' }, v.parts.map((p, i) => h('li', { class: 'part' },
    h('span', { class: 'part__steps' }, partSteps(p, i)),
    h('span', { class: 'part__who' }, `Called itself ${clientName(p.client)}`, partPace(p) ? h('span', { class: 'part__pace' }, partPace(p)) : null),
    h('span', { class: ['part__read', p.reading ? '' : 'is-quiet'] }, partReading(p)))),
  v.truncated ? h('li', { class: 'part part--rest' }, `Only the first ${v.parts.length} parts are told apart.`) : null);
  const open = v.parts.length <= PARTS && v.parts.some((p) => p.reading);
  return [
    h('p', { class: 'reading' }, h('strong', null, 'A mixed visit. '), `${changeWords(v)} `, h('span', { class: 'muted' }, 'One person with two tools and two people behind one address look the same from here.')),
    open ? list : h('details', { class: 'fold' }, h('summary', null, `The ${v.parts.length} parts, with the pace of each`), list)];
}

// Steps of a campaign this visit made somewhere on its way. It is no member:
// a member begins with them. `joined` is the campaign it does belong to.
const CONTAINED = 2;
export function containedView(d) {
  const all = (Array.isArray(d?.contained_campaigns) ? d.contained_campaigns : []).filter((c) => c && isCampaignId(c.id));
  if (!all.length) return null;
  const timeline = Array.isArray(d.timeline) ? d.timeline : [];
  const line = (c, first) => {
    const at = Date.parse(c.first_seen);
    const i = timeline.findIndex((e) => e?.classification !== 'correlation_signal' && Date.parse(e?.time) === at);
    return h('p', { class: 'joined' },
      h('span', null, `${first ? 'Contains' : 'And'} the ${plural(Number(c.steps) || 0, 'step')} of a campaign of ${plural(Number(c.source_count) || 0, 'address', 'addresses')}, from ${i >= 0 ? `step ${formatCount(i + 1)} at ` : ''}`, h('time', { datetime: c.first_seen, title: formatDateTime(c.first_seen) }, formatClock(c.first_seen)), '.'),
      h('a', { href: href('campaigns', c.id), 'aria-label': `See the campaign of ${plural(Number(c.source_count) || 0, 'address', 'addresses')}` }, 'See the campaign'));
  };
  // Already said to be part of one: the others are for who wants them.
  const joined = isCampaignId(d.campaign_id);
  const shown = joined && all.length > 1 ? 0 : CONTAINED;
  const rest = all.slice(shown);
  return h('div', { class: 'contains' }, all.slice(0, shown).map((c, i) => line(c, !i)),
    rest.length ? h('details', { class: 'fold' }, h('summary', null, shown ? `The steps of ${plural(rest.length, 'more campaign')}` : `It also contains the steps of ${formatCount(rest.length)} other campaigns`), rest.map((c, i) => line(c, !shown && !i))) : null,
    h('p', { class: 'note' }, joined ? 'A visit is counted in one campaign only.' : 'It is not counted there: members begin with those steps, and this visit made them on its way.'));
}

// Which of the planted things came back, by the names they have in the
// configuration. The values are never sent to the console.
const bait = (id) => h('a', { href: href('honeytokens', { t: id }) }, h('code', null, id));
const baits = (ids) => ids.map((id, i) => [i ? (i === ids.length - 1 ? ' and ' : ', ') : null, bait(id)]);
export function plantedLine(d) {
  const p = plantedIds(d);
  if (!p.credentials.length && !p.instructions.length) return null;
  return h('p', { class: 'reading' }, 'It ',
    p.credentials.length ? [`used the planted credential${p.credentials.length > 1 ? 's' : ''} `, baits(p.credentials)] : null,
    p.credentials.length && p.instructions.length ? ' and ' : null,
    p.instructions.length ? [`followed the planted instruction${p.instructions.length > 1 ? 's' : ''} `, baits(p.instructions)] : null, '.');
}

// Older servers: the automation observations with the server's detail.
export function observationList(d) {
  const items = Array.isArray(d?.automation?.evidence) ? d.automation.evidence : [];
  return items.length ? h('ul', { class: 'signals' }, items.map((o) => {
    const m = evidenceMeta(o?.code);
    return h('li', { class: 'signal' }, h('p', { class: 'signal__title' }, m.title), o?.detail ? h('p', { class: 'signal__detail' }, String(o.detail)) : null);
  })) : null;
}

// The steps that say something: those a rule matched, the canaries and the
// links between decoys. A quiet visit shows its first steps instead.
export function keySteps(timeline, max = 7) {
  const list = (Array.isArray(timeline) ? timeline : []).map((ev, i) => ({ ev, i }));
  const telling = list.filter(({ ev }) => (ev.rule_ids || []).length || ev.classification !== 'interaction');
  const from = telling.length ? telling : list;
  // The ones with something to say in words come first when not all fit;
  // what is shown stays in the order it happened.
  const said = (x) => (x.ev.classification !== 'correlation_signal' && tellingClause(x.ev.rule_ids) ? 0 : 1);
  const steps = [...from].sort((a, b) => said(a) - said(b) || a.i - b.i).slice(0, max).sort((a, b) => a.i - b.i);
  return { steps, rest: from.length - steps.length, telling: telling.length > 0 };
}

export function keyStepList(timeline, { onHot, max, source } = {}) {
  const k = keySteps(timeline, max);
  if (!k.steps.length) return null;
  return h('ol', { class: 'steps steps--key' }, k.steps.map(({ ev, i }) => {
    const li = h('li', { class: 'step', 'data-step': String(i) },
      h('span', { class: 'step__n' }, String(i + 1)),
      h('span', { class: 'step__mark', 'aria-hidden': 'true' }, glyph(ev.classification)),
      h('div', { class: 'step__body' }, tellingLine(ev), eventSummary({ ...ev, source }, { max: 120 }), (ev.rule_ids || []).length ? ruleChips(ev.rule_ids, undefined, { max: 3 }) : null),
      h('time', { class: 'step__when', datetime: ev.time, title: formatDateTime(ev.time) }, formatClock(ev.time)));
    if (onHot) {
      li.addEventListener('pointerenter', () => onHot(i, true));
      li.addEventListener('pointerleave', () => onHot(i, false));
    }
    return li;
  }), k.rest > 0 ? h('li', { class: 'step step--rest' }, `and ${formatCount(k.rest)} more`) : null);
}

// What makes a step worth stopping at, in words above the request itself. A
// correlation signal already says it in its own sentence.
const tellingLine = (ev) => {
  const text = ev.classification === 'correlation_signal' ? '' : tellingClause(ev.rule_ids);
  return text ? h('strong', { class: 'step__why' }, text) : null;
};

// Every step in order, under the stage the rules put it in, with long
// pauses said in words. `rowHref(key)` opens a step.
export function stepList(d, { rowHref, onHot }) {
  const items = storyItems(d?.timeline, d?.phases, { idleMs: pauseMs(d) });
  if (!items.length) return empty('This visit has no readable events', 'They aged out of memory since it was listed.', null, { icon: 'story' });
  // Where the client changed, before the stage that opens there.
  const parts = visitParts(d)?.parts || [];
  parts.forEach((p, i) => {
    if (!i || p.start < 0) return;
    let k = items.findIndex((it) => it.type === 'event' && it.index === p.start);
    if (k > 0 && items[k - 1].type === 'phase') k--;
    if (k >= 0) items.splice(k, 0, { type: 'change', part: p });
  });
  return h('ol', { class: 'steps', 'aria-label': 'Steps, oldest first' }, items.map((it) => {
    if (it.type === 'change') return h('li', { class: 'steps__change' }, h('strong', null, `From here it called itself ${clientName(it.part.client)}`), partPace(it.part) ? h('span', null, partPace(it.part)) : null);
    if (it.type === 'idle') return h('li', { class: 'steps__quiet' }, h('span', null, `${formatDurationMs(it.ms)} quiet`));
    if (it.type === 'phase') {
      const same = formatClock(it.first) === formatClock(it.last);
      return h('li', { class: 'steps__stage' },
        h('strong', { title: stageMeta(it.stage).hint || null }, stageLabel(it.stage)),
        h('span', null, `${formatCount(it.count)} step${it.count === 1 ? '' : 's'}, ${same ? formatClock(it.first) : `${formatClock(it.first)} to ${formatClock(it.last)}`} ${zoneLabel(new Date(it.first))}`));
    }
    const ev = it.ev;
    const key = keyOfEntry(ev);
    const signal = ev.classification === 'correlation_signal';
    const summary = eventSummary({ ...ev, source: d.source }, { max: 160 });
    const li = h('li', { class: ['step', 'story__event', signal ? 'step--signal' : ''], 'data-key': key },
      h('span', { class: 'step__n' }, String(it.index + 1)),
      h('span', { class: 'step__mark', 'aria-hidden': 'true' }, glyph(ev.classification)),
      h('div', { class: 'step__body' },
        tellingLine(ev),
        isEventId(ev.event_id) ? h('a', { class: 'story__summary', href: rowHref(key), 'data-row-link': '', 'data-key': key }, summary) : summary,
        h('div', { class: 'step__meta' },
          signal ? h('span', null, 'Linked by a rule') : h('code', null, ev.sensor || '—'),
          ev.node_id && ev.node_id !== 'local' ? h('span', null, `forwarded, ${String(ev.node_id).slice(0, 8)}`) : null,
          (ev.rule_ids || []).length ? ruleChips(ev.rule_ids) : null,
          plantedIds(ev).all.length ? h('span', null, 'planted: ', baits(plantedIds(ev).all)) : null)),
      h('div', { class: 'step__when' },
        h('time', { datetime: ev.time, title: formatDateTime(ev.time) }, clockMs(ev.time)),
        it.gap === null ? null : h('span', { class: ['step__gap', it.gap < 1000 ? 'step__gap--fast' : ''] }, `+${formatDurationMs(it.gap)}`)));
    if (onHot) {
      li.addEventListener('pointerenter', () => onHot(it.index, true));
      li.addEventListener('pointerleave', () => onHot(it.index, false));
    }
    return li;
  }));
}

export const surfaceChips = (d) => decoysOf(d).map((s) => chip(s, { mono: true }));
