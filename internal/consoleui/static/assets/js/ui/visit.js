// Pieces of one visit shared by the sessions list (the pane beside it) and
// the story page: the key steps, the step list, and the way a visit reads.
// Every received string stays evidence.

import { h } from '../lib/dom.js';
import { isEventId } from '../lib/route.js';
import { formatClock, formatCount, formatDateTime, zoneLabel } from '../lib/format.js';
import { eventKey } from '../lib/origin.js';
import { storyItems, stageMeta, formatDurationMs, assessmentOf, evidenceMeta } from '../lib/story.js';
import { actorProfile } from '../lib/insight.js';
import { readingOf } from '../lib/visit.js';
import { pauseMs } from '../lib/track.js';
import { evidence, glyph, chip, empty } from './components.js';
import { ruleChips } from '../screens/shared.js';

export const keyOfEntry = (e) => eventKey({ id: e.event_id, node: e.node_id && e.node_id !== 'local' ? { id: e.node_id } : undefined });

// Milliseconds matter at sub-second pace.
export function clockMs(t) {
  const n = Date.parse(t);
  if (!Number.isFinite(n)) return formatClock(t);
  return `${formatClock(t)}.${String(new Date(n).getUTCMilliseconds()).padStart(3, '0')}`;
}

export const stageLabel = (s) => stageMeta(s).label;

// How the visit reads, in one sentence with the server's own words when it
// has them.
export function readingLine(d) {
  const r = readingOf(d);
  const p = actorProfile(d?.actor);
  if (p) return h('p', { class: 'reading' }, h('strong', null, `${r.phrase}. `), p.summary && r.key !== 'plain' ? `${p.summary} ` : null, h('span', { class: 'muted' }, `${p.tally}; a reading, not a verdict.`));
  const a = assessmentOf(d?.automation);
  return h('p', { class: 'reading' }, h('strong', null, `${a.label}. `), h('span', { class: 'muted' }, `${a.observations} observation${a.observations === 1 ? '' : 's'}; a reading, not a verdict.`));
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
  return { steps: from.slice(0, max), rest: from.length - Math.min(max, from.length), telling: telling.length > 0 };
}

export function keyStepList(timeline, { onHot, max } = {}) {
  const k = keySteps(timeline, max);
  if (!k.steps.length) return null;
  return h('ol', { class: 'steps steps--key' }, k.steps.map(({ ev, i }) => {
    const li = h('li', { class: 'step', 'data-step': String(i) },
      h('span', { class: 'step__n' }, String(i + 1)),
      h('span', { class: 'step__mark', 'aria-hidden': 'true' }, glyph(ev.classification)),
      h('div', { class: 'step__body' }, evidence(ev.summary || '(no summary)', { max: 120 }), (ev.rule_ids || []).length ? ruleChips(ev.rule_ids, undefined, { max: 3 }) : null),
      h('time', { class: 'step__when', datetime: ev.time, title: formatDateTime(ev.time) }, formatClock(ev.time)));
    if (onHot) {
      li.addEventListener('pointerenter', () => onHot(i, true));
      li.addEventListener('pointerleave', () => onHot(i, false));
    }
    return li;
  }), k.rest > 0 ? h('li', { class: 'step step--rest' }, `and ${formatCount(k.rest)} more`) : null);
}

// Every step in order, under the stage the rules put it in, with long
// pauses said in words. `rowHref(key)` opens a step.
export function stepList(d, { rowHref, onHot }) {
  const items = storyItems(d?.timeline, d?.phases, { idleMs: pauseMs(d) });
  if (!items.length) return empty('This session has no indexed events', 'They aged out of the index since it was listed.', null, { icon: 'story' });
  return h('ol', { class: 'steps', 'aria-label': 'Steps, oldest first' }, items.map((it) => {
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
    const summary = evidence(ev.summary || '(no summary)', { max: 160 });
    const li = h('li', { class: ['step', 'story__event', signal ? 'step--signal' : ''], 'data-key': key },
      h('span', { class: 'step__n' }, String(it.index + 1)),
      h('span', { class: 'step__mark', 'aria-hidden': 'true' }, glyph(ev.classification)),
      h('div', { class: 'step__body' },
        isEventId(ev.event_id) ? h('a', { class: 'story__summary', href: rowHref(key), 'data-row-link': '', 'data-key': key }, summary) : summary,
        h('div', { class: 'step__meta' },
          signal ? h('span', null, 'Linked by a rule') : h('code', null, ev.sensor || '—'),
          ev.node_id && ev.node_id !== 'local' ? h('span', null, `forwarded, ${String(ev.node_id).slice(0, 8)}`) : null,
          (ev.rule_ids || []).length ? ruleChips(ev.rule_ids) : null)),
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

export const surfaceChips = (d) => (Array.isArray(d?.sensors) ? d.sensors : []).filter((s) => s !== 'correlator').map((s) => chip(s, { mono: true }));
