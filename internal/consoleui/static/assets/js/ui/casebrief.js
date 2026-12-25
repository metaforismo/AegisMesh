// A case in short, for the pane beside the list and beside a notice: what is
// known, what arrived since, the last thing someone wrote. And the pieces the
// case's own page shares with it.

import { h, mount } from '../lib/dom.js';
import { href } from '../lib/route.js';
import { formatCount, formatRelative, formatDurationMs } from '../lib/format.js';
import { summaryOf, mergeFeed, activityWords, newestPerSource, eventCountOf } from '../lib/workspace.js';
import { plural, listJoin } from '../lib/insight.js';
import { sevChip, evidence, labelFor, timeEl } from './components.js';
import { ruleChips } from '../screens/shared.js';

// Newer events are looked for from this many of the case's sources.
export const FRESH_SOURCES = 5;

export const caseHref = (id) => href('investigations', id);
export const whoText = (inv, meId) => (!inv.assignee ? 'Nobody has it' : inv.assignee === meId ? 'You have it' : `${inv.assignee_name || inv.assignee} has it`);

// "7 events from 1 source on 3 decoys, over 44 min, the last 1 h ago." in
// words the record supports.
export function knownText(inv) {
  const s = summaryOf(inv);
  const n = eventCountOf(inv);
  if (!n) return 'No evidence attached yet.';
  const parts = [plural(n, 'event')];
  if (s.sources) parts.push(`from ${plural(s.sources, 'source')}`);
  const decoys = s.sensors.filter((x) => x !== 'correlate').length;
  if (decoys) parts.push(`on ${plural(decoys, 'decoy')}`);
  const span = s.firstSeen && s.lastSeen ? Date.parse(s.lastSeen) - Date.parse(s.firstSeen) : 0;
  return `${parts.join(' ')}${span > 0 ? `, over ${formatDurationMs(span)}` : ''}${s.lastSeen ? `, ${n === 1 ? 'seen' : 'the last'} ${formatRelative(s.lastSeen)}` : ''}.`;
}

// What the case's sources sent after the newest event attached from each:
// [{ source, since, n }], or null when it could not be asked.
export async function freshEvidence(ctx, inv, signal) {
  const from = newestPerSource(inv.events);
  if (!from.length || !ctx.api.events) return { rows: [], checked: 0, of: from.length };
  const asked = from.slice(0, FRESH_SOURCES);
  try {
    const rows = await Promise.all(asked.map(async ({ source, time }) => {
      const since = new Date(Date.parse(time) + 1).toISOString();
      const res = await ctx.api.events({ source, since }, '', 1, { signal });
      return { source, since, n: Number(res?.total_matched) || 0 };
    }));
    return { rows: rows.filter((r) => r.n > 0), checked: asked.length, of: from.length };
  } catch (err) {
    if (err?.name === 'AbortError') throw err;
    return null;
  }
}

export function freshList(fresh) {
  if (!fresh) return h('p', { class: 'quiet' }, 'Newer events could not be read.');
  return [
    fresh.rows.length
      ? h('ul', { class: 'changes' }, fresh.rows.map((r) => h('li', null, h('a', { class: 'change-row', href: href('events', { source: r.source, since: r.since }) },
        h('span', { class: 'change-row__n' }, formatCount(r.n)), h('span', { class: 'change-row__t' }, `newer ${r.n === 1 ? 'event' : 'events'} from `, evidence(r.source, { max: 40 }))))))
      : h('p', { class: 'quiet' }, fresh.checked ? 'Its sources have sent nothing newer than what is attached.' : 'No source to follow yet.'),
    fresh.of > fresh.checked ? h('p', { class: 'note' }, `Checked ${fresh.checked} of ${plural(fresh.of, 'source')}.`) : null];
}

export function caseBrief(ctx, inv, { signal } = {}) {
  const s = summaryOf(inv);
  const feed = mergeFeed(inv.activity, inv.notes);
  const last = [...feed].reverse().find((x) => x.type === 'note');
  const change = [...feed].reverse().find((x) => x.type !== 'note');
  const freshSlot = h('div', null, h('p', { class: 'quiet' }, 'Reading newer events…'));
  freshEvidence(ctx, inv, signal).then((f) => { if (!signal?.aborted) mount(freshSlot, freshList(f)); }).catch(() => {});
  return h('div', { class: 'pane__in' },
    h('div', { class: 'pane__head' },
      h('div', { class: 'pane__title' }, h('h2', { id: 'pane-title', tabindex: '-1' }, inv.title || '(untitled)'), sevChip(s.maxSeverity)),
      h('p', { class: 'pane__facts' }, `${listJoin([labelFor(inv.status), `${labelFor(inv.priority || 'unknown').toLowerCase()} priority`])}.${'assignee' in inv ? ` ${whoText(inv, ctx.me?.id || '')}.` : ''} Updated ${formatRelative(inv.updated_at)}.`)),
    h('div', { class: 'btn-row' }, h('a', { class: ['btn', 'btn--primary'], href: caseHref(inv.id) }, 'Open the case')),
    h('section', { class: 'evsec' }, h('h3', null, 'What we know'), h('p', null, knownText(inv)), s.ruleIds.length ? h('p', null, ruleChips(s.ruleIds, undefined, { max: 8 })) : null),
    h('section', { class: 'evsec' }, h('h3', null, 'What is new'), freshSlot),
    h('section', { class: 'evsec' }, h('h3', null, 'Last note'), last
      ? h('div', { class: 'feednote' }, h('p', { class: 'feed__line' }, h('span', { class: 'feed__who' }, last.author), h('span', { class: 'feed__when' }, last.at ? timeEl(last.at, { relative: true }) : '')), h('p', { class: 'note-text' }, last.text))
      : h('p', { class: 'quiet' }, 'Nobody has written anything yet.')),
    change ? h('p', { class: 'note' }, 'Last change: ', h('bdi', null, change.actorName), ` ${activityWords(change.kind).verb}, ${formatRelative(change.at)}.`) : null);
}
