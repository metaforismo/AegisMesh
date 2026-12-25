// A case in short, for the pane beside the list and beside a notice: what is
// known, what arrived since, the last thing someone wrote. And the pieces the
// case's own page shares with it.

import { h, mount } from '../lib/dom.js';
import { href } from '../lib/route.js';
import { formatCount, formatRelative, formatDurationMs } from '../lib/format.js';
import { summaryOf, mergeFeed, activityWords, newestPerSource, eventCountOf, evidenceLedger, ledgerText, caseTally, isArchived } from '../lib/workspace.js';
import { plural, listJoin } from '../lib/insight.js';
import { sevChip, evidence, sourceName, labelFor, timeEl } from './components.js';
import { ruleChips } from '../screens/shared.js';

// An older server is asked source by source, and only for this many.
export const FRESH_SOURCES = 5;
// Sources with something newer whose events are counted; the rest are named.
const COUNTED = 12;
const SOURCE_PAGES = 5;

export const caseHref = (id) => href('investigations', id);
export const whoText = (inv, meId) => (!inv.assignee ? 'Nobody has it' : inv.assignee === meId ? 'You have it' : `${inv.assignee_name || inv.assignee} has it`);

// "7 events from 1 source on 3 decoys, over 44 min, the last 1 h ago." in
// words the record supports.
export function knownText(inv) {
  const s = summaryOf(inv);
  const n = eventCountOf(inv);
  if (!n) return 'No evidence attached yet.';
  const parts = [caseTally(inv)];
  if (s.sources) parts.push(`from ${plural(s.sources, 'source')}`);
  const decoys = s.sensors.filter((x) => x !== 'correlate').length;
  if (decoys) parts.push(`on ${plural(decoys, 'decoy')}`);
  const span = s.firstSeen && s.lastSeen ? Date.parse(s.lastSeen) - Date.parse(s.firstSeen) : 0;
  return `${parts.join(' ')}${span > 0 ? `, over ${formatDurationMs(span)}` : ''}${s.lastSeen ? `, ${n === 1 ? 'seen' : 'the last'} ${formatRelative(s.lastSeen)}` : ''}.`;
}

// Which of the case's sources were seen again. The server lists every source
// of the last 7 days, latest first, so one or two pages answer for all of
// them: reading stops at the first source seen before anything attached.
async function seenAgain(ctx, from, signal) {
  const want = new Map(from.map((x) => [x.source, Date.parse(x.time)]));
  const oldest = Math.min(...want.values());
  const again = [];
  let cursor = '';
  for (let i = 0; i < SOURCE_PAGES; i++) {
    const page = await ctx.api.sources({ window: '7d', sort: 'last_seen' }, cursor, 200, { signal });
    if (!page?.sort) return null; // an older server ignored the order
    const list = Array.isArray(page.sources) ? page.sources : [];
    for (const s of list) if (want.has(s.source) && Date.parse(s.last_seen) > want.get(s.source)) again.push(s.source);
    cursor = page.next_cursor || '';
    if (!cursor || Date.parse(list[list.length - 1]?.last_seen) <= oldest) return again;
  }
  return null;
}

// What the case's sources sent after the newest event attached from each:
// { rows: [{ source, since, n }], checked, of }, or null when it could not
// be asked. `checked` is how many sources the answer speaks for.
export async function freshEvidence(ctx, inv, signal) {
  const from = newestPerSource(inv.events);
  if (!from.length || !ctx.api.events) return { rows: [], checked: 0, of: from.length };
  let asked = from.slice(0, FRESH_SOURCES);
  let checked = asked.length;
  let unread = [];
  if (ctx.api.sources) {
    try {
      const again = await seenAgain(ctx, from, signal);
      if (again) {
        const newer = from.filter((x) => again.includes(x.source));
        asked = newer.slice(0, COUNTED);
        unread = newer.slice(COUNTED);
        checked = from.length;
      }
    } catch (err) {
      if (err?.name === 'AbortError') throw err;
      // Refused by an older server: ask source by source.
    }
  }
  try {
    const rows = await Promise.all(asked.map(async ({ source, time }) => {
      const since = new Date(Date.parse(time) + 1).toISOString();
      const res = await ctx.api.events({ source, since }, '', 1, { signal });
      return { source, since, n: Number(res?.total_matched) || 0 };
    }));
    return { rows: rows.filter((r) => r.n > 0), checked, of: from.length, more: unread.length };
  } catch (err) {
    if (err?.name === 'AbortError') throw err;
    return null;
  }
}

export function freshList(fresh) {
  if (!fresh) return h('p', { class: 'quiet' }, 'Newer events could not be read.');
  const back = fresh.rows.length + (fresh.more || 0);
  return [
    fresh.rows.length && fresh.checked === fresh.of && fresh.of > 1 ? h('p', { class: 'known' }, `${back} of its ${fresh.of} sources came back after the newest event attached from each. The others have sent nothing newer in the last 7 days.`) : null,
    fresh.rows.length
      ? h('ul', { class: 'changes' }, fresh.rows.map((r) => h('li', null, h('a', { class: 'change-row', href: href('events', { source: r.source, since: r.since }) },
        h('span', { class: 'change-row__n' }, formatCount(r.n)), h('span', { class: 'change-row__t' }, `newer ${r.n === 1 ? 'event' : 'events'} from `, sourceName(r.source, { max: 40 }))))))
      : h('p', { class: 'quiet' }, !fresh.checked ? 'No source to follow yet.' : fresh.checked < fresh.of ? `The ${plural(fresh.checked, 'source')} checked, of ${fresh.of}, sent nothing newer than what is attached.` : fresh.of === 1 ? 'Its source has sent nothing newer than what is attached, in the last 7 days.' : `None of its ${fresh.of} sources has sent anything newer than what is attached, in the last 7 days.`),
    fresh.more ? h('p', { class: 'note' }, `${plural(fresh.more, 'more source')} came back too.`) : null,
    fresh.of > fresh.checked ? h('p', { class: 'note' }, fresh.rows.length ? `Checked ${fresh.checked} of ${plural(fresh.of, 'source')}. The others were not checked.` : `The other ${fresh.of - fresh.checked} were not checked, so they may have come back.`) : null];
}

// The first note of a case opened from a visit or a campaign is the server's
// record of how it began, written in ids. One sentence says the same; the
// record itself stays a click away on the case's page.
export function openedNote(text) {
  const m = /^Opened from (session|campaign) /.exec(String(text ?? ''));
  if (!m) return '';
  const n = /(\d+)(?: events?(?: and (\d+) signals? of AegisMesh)?)? attached,/.exec(text);
  return `Opened from a ${m[1] === 'session' ? 'visit' : 'campaign'}${n ? `, with ${n[1] === '1' ? 'one event' : `${n[1]} events`}${n[2] ? ` and ${plural(Number(n[2]), 'signal')}` : ''} attached` : ''}.`;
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
      h('p', { class: 'pane__facts' }, `${listJoin([isArchived(inv) ? 'Archived' : labelFor(inv.status), `${labelFor(inv.priority || 'unknown').toLowerCase()} priority`])}.${'assignee' in inv ? ` ${whoText(inv, ctx.me?.id || '')}.` : ''} Updated ${formatRelative(inv.updated_at)}.`)),
    h('div', { class: 'btn-row' }, h('a', { class: ['btn', 'btn--primary'], href: caseHref(inv.id) }, 'Open the case')),
    h('section', { class: 'evsec' }, h('h3', null, 'What we know'), h('p', null, knownText(inv), ' ', h('span', { class: 'muted' }, ledgerText(evidenceLedger(inv), caseTally(inv)))), s.ruleIds.length ? h('p', null, ruleChips(s.ruleIds, undefined, { max: 8 })) : null),
    h('section', { class: 'evsec' }, h('h3', null, 'What is new'), freshSlot),
    h('section', { class: 'evsec' }, h('h3', null, 'Last note'), last
      ? h('div', { class: 'feednote' }, h('p', { class: 'feed__line' }, h('span', { class: 'feed__who' }, last.author), h('span', { class: 'feed__when' }, last.at ? timeEl(last.at, { relative: true }) : '')), h('p', { class: 'note-text' }, openedNote(last.text) || last.text))
      : h('p', { class: 'quiet' }, 'Nobody has written anything yet.')),
    change ? h('p', { class: 'note' }, 'Last change: ', h('bdi', null, change.actorName), ` ${activityWords(change.kind).verb}, ${formatRelative(change.at)}.`) : null);
}
