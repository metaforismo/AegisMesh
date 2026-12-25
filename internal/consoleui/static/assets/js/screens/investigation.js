// One case (the API calls it an investigation): the surface someone comes back
// to every day. What is
// new since they were here comes first, then what is known, drawn and listed
// by source; beside it what to do next, and what people wrote, newest first.
//
// Edits are optimistic: the page changes at once, the request runs, and on
// failure the change is rolled back and the operator is told why. Two things
// are not optimistic, because they can destroy evidence: detaching an event
// whose copy is kept here, and deleting an archived case. An archived case is
// read-only. The server's answer (the whole investigation) then redraws the notes and the
// facts. An older server has no assignee, activity, summary or origin: the
// page draws what it has and computes the summary from the events.

import { h, mount } from '../lib/dom.js';
import { href, isSessionId } from '../lib/route.js';
import { PRIORITIES } from '../lib/taxonomy.js';
import { formatCount, formatDateTime, formatRelative } from '../lib/format.js';
import {
  STATUS_FLOW, STATUS_WORDS, MAX_EVIDENCE, normalizeOrigin, workspaceFeatures, summaryOf, groupEvidence, mergeFeed,
  activityWords, assigneeOptions, eligibleAssignees, assigneeName, readCaseSeen, writeCaseSeen, isNews, evidenceTrack, nextSteps,
  evidenceLedger, readDeletion, tallyText, caseTally, activityDetail, detachAsks, ledgerText, EVIDENCE_STATES, EVIDENCE_REASONS, isArchived,
} from '../lib/workspace.js';
import { basisWords, isMissingEndpoint, plural } from '../lib/insight.js';
import { describeError } from '../lib/api.js';
import { readingOf } from '../lib/visit.js';
import { onDay, visitPlace } from '../lib/memory.js';
import { BUILTIN_PERMS } from '../lib/perms.js';
import { banner, pageHead, kv, sevChip, sourceName, toast, openDialog, inputField, timeEl, labelFor, copyable, segmented, chip } from '../ui/components.js';
import { confirmAction } from '../ui/settings-kit.js';
import { openSummary } from '../ui/summary.js';
import { caseSummary, lastConclusion } from '../lib/summary.js';
import { sessionTrackView, trackKey } from '../ui/track.js';
import { eventLog, eventPage } from '../ui/eventlog.js';
import { ruleChips } from './shared.js';
import { downloadActions } from '../ui/downloads.js';
import { freshEvidence, freshList, knownText, openedNote } from '../ui/casebrief.js';
import { icon } from '../ui/icons.js';

const NOTE_MAX = 4000;
// Events listed per source before the rest fold.
const LISTED = 8;
// Sources whose evidence is drawn; the others are listed.
const DRAWN = 3;

const storage = () => {
  try {
    return globalThis.localStorage || null;
  } catch {
    return null;
  }
};

// Who the case may be assigned to: the server's list (round 8), else, for
// someone who may read accounts, the accounts whose role reads
// investigations; else nobody beyond you and the current assignee.
async function loadAssignees(ctx) {
  try {
    const res = await ctx.api.assignees({ signal: ctx.signal });
    return Array.isArray(res?.assignees) ? res.assignees : [];
  } catch (err) {
    if (err?.name === 'AbortError' || !isMissingEndpoint(err) || !ctx.can('accounts.read')) return [];
  }
  try {
    const [acc, roles] = await Promise.all([ctx.api.accounts({ signal: ctx.signal }), ctx.api.roles({ signal: ctx.signal }).catch(() => null)]);
    const byRole = new Map((roles?.items || []).map((r) => [r.id, r.permissions || []]));
    return eligibleAssignees(acc?.items, (role) => byRole.get(role) || BUILTIN_PERMS[role] || [], ctx.session?.tenant || '');
  } catch {
    return [];
  }
}

// Why the server would not let go of the last copy of an event.
export const LAST_COPY = 'This case may hold the only copy of this event: the server could not find it in the stored evidence or in another case. Removing it would destroy it, so someone who may delete cases has to do that.';
const detachRefusal = (err) => (err?.reason === 'last_copy' ? LAST_COPY : err?.reason === 'archived' ? 'The case was archived in the meantime. Restore it to change it.' : '');

const section = (id, title, aside, ...body) => h('section', { class: ['casesec', `casesec--${id}`], 'aria-labelledby': `case-${id}` },
  h('div', { class: 'area__head' }, h('h2', { id: `case-${id}` }, title), aside), body);

// The visit the case is about: how it reads and whether its visitor had been
// here before. Null for a campaign, for several addresses, and for a role
// that may not read the evidence.
function visitView(v) {
  if (!v || typeof v !== 'object') return null;
  const r = readingOf({ actor: v.reading });
  const reads = (r.mixed ? r.whole : r.phrase).replace(/^R/, 'r');
  const why = basisWords(v.reading);
  const who = v.visitor?.seen === 'before' && v.visitor.first_seen ? `Its visitor had been here before, first ${onDay(v.visitor.first_seen)}.${visitPlace(v.visitor) ? ` ${visitPlace(v.visitor)}.` : ''}` : v.visitor?.seen === 'first_time' ? `It was the first visit of this address that is remembered.${Number(v.visitor.visits) > 1 ? ' It has come back since.' : ''}` : '';
  return h('div', { class: 'casevisit' },
    h('p', null, !v.reading ? 'How the visit reads was not worked out before its events were gone. ' : r.key === 'plain' ? 'The visit has no clear reading. ' : [h('strong', null, `${r.mixed ? 'The kind of client changed during the visit. Taken as one, it' : 'The visit'} ${reads}${why ? `, because ${why}` : ''}. `), h('span', { class: 'muted' }, 'A reading, not a verdict. ')], who),
    isSessionId(v.id) ? h('p', null, h('a', { href: href('sessions', v.id) }, 'Read the visit step by step')) : h('p', { class: 'note' }, 'Its steps can no longer be opened; a summary is remembered.'));
}

export default {
  title: 'Case',
  async render(root, ctx) {
    const id = ctx.route.params.id;
    let inv = await ctx.api.investigation(id, { signal: ctx.signal });
    ctx.setTitle?.(inv?.title || '');
    const archived = isArchived(inv);
    // An archived case is a record: nothing on it changes until it is restored.
    const canWrite = ctx.can('investigations.write') && !archived;
    const has = workspaceFeatures(inv);
    const meId = ctx.me?.id || '';
    const meName = ctx.me?.name || ctx.session?.principal?.name || '';
    const events = Array.isArray(inv.events) ? inv.events : [];
    const indexed = new Set(events.map((e) => e.id));
    let eventIds = [...(inv.event_ids || [])];
    const missing = eventIds.filter((eid) => !indexed.has(eid));
    // The state of each event is read from the record held now (`inv`), never
    // kept beside it: what the page says and what a click decides come from
    // the same place, also after a change made here or by someone else.
    const stateSlots = [];
    const paintStates = () => {
      const l = evidenceLedger(inv);
      for (const { eid, slot } of stateSlots) {
        const e = l?.of.get(eid);
        // Beside an event only when it is not kept: the usual case needs no mark.
        mount(slot, e && e.state !== 'kept' ? h('span', { class: ['chip', `chip--ev-${e.state}`], title: EVIDENCE_STATES[e.state].text }, EVIDENCE_STATES[e.state].label) : null);
      }
    };
    const stateChip = (eid) => { const slot = h('span', { class: 'evstate' }); stateSlots.push({ eid, slot }); return slot; };
    // The case as the server has it now, past the page's cache; null when it
    // could not be read, which every caller treats as "do not assume".
    const readNow = async () => {
      if (!ctx.api.investigationNow) return null;
      try {
        const now = await ctx.api.investigationNow(id, { signal: ctx.signal });
        settle(now);
        return now;
      } catch (err) {
        if (err?.name === 'AbortError') throw err;
        return null;
      }
    };
    const state = { title: inv.title || '(untitled)', status: inv.status, priority: inv.priority, assignee: inv.assignee || '' };
    const pendingNotes = [];
    // When this account was last shown the case; now is remembered for next
    // time. Someone new to it is told of no changes.
    const seenBy = meId || (meName ? `name:${meName}` : '');
    const seenAt = readCaseSeen(storage(), seenBy)[id] || '';
    writeCaseSeen(storage(), seenBy, id, new Date().toISOString());
    let fresh = null;
    let freshKnown = false;
    let rules = [];

    const failed = (err, what) => toast('error', `${what} was not saved and has been undone. ${err?.message || ''}`.trim());

    // ---- Regions redrawn from the server's answers -------------------------------
    const titleText = h('span', null, state.title);
    const updated = h('span', null, timeEl(inv.updated_at));
    const knownSlot = h('div');
    const newSlot = h('div');
    const nextSlot = h('div');
    const feedSlot = h('div');
    const evidenceCount = h('span', { class: 'note' });
    const paintEvidenceCount = () => { evidenceCount.textContent = eventIds.length ? `${formatCount(eventIds.length)} of at most ${MAX_EVIDENCE} events and signals` : ''; };
    paintEvidenceCount();

    const paintKnown = () => {
      const s = summaryOf(inv);
      mount(knownSlot,
        h('p', { class: 'known' }, s.maxSeverity ? ['Highest severity ', sevChip(s.maxSeverity), ' '] : null, knownText({ ...inv, event_ids: eventIds, event_count: eventIds.length })),
        visitView(inv.visit),
        s.ruleIds.length ? h('p', { class: 'known__rules' }, ruleChips(s.ruleIds, undefined, { max: 12 })) : null,
        ledgerView(evidenceLedger(inv)));
    };

    const feedOf = () => mergeFeed(has.activity ? inv.activity : [], [...(Array.isArray(inv.notes) ? inv.notes : []), ...pendingNotes]);
    const news = () => feedOf().filter((x) => isNews(x, seenAt, { meId, meName }));
    const paintNew = () => {
      const by = news();
      mount(newSlot,
        by.length ? h('p', { class: 'known' }, `${plural(by.length, 'change')} by others since you were here ${formatRelative(seenAt)}, marked below.`) : null,
        freshKnown ? freshList(fresh) : h('p', { class: 'quiet' }, 'Reading newer events…'));
    };

    const feedItem = (x) => {
      const isNew = isNews(x, seenAt, { meId, meName });
      const flag = isNew ? h('span', { class: 'feed__new' }, 'New') : null;
      if (x.type === 'note') {
        return h('li', { class: ['feed__item', 'feed__item--note', x.pending ? 'is-pending' : ''] },
          h('p', { class: 'feed__line' }, h('span', { class: 'feed__who' }, x.author), h('span', { class: 'feed__when' }, x.pending ? 'saving…' : x.at ? timeEl(x.at, { relative: true }) : ''), flag),
          openedNote(x.text) ? [h('p', { class: 'note-text' }, openedNote(x.text)), h('details', { class: 'fold' }, h('summary', null, 'As the server recorded it'), h('p', { class: 'note-text' }, x.text))] : h('p', { class: 'note-text' }, x.text));
      }
      return h('li', { class: ['feed__item', 'feed__item--activity'] },
        h('p', { class: 'feed__line' }, h('bdi', null, x.actorName), ` ${activityWords(x.kind).verb}`, x.detail ? `: ${activityDetail(x.detail)}` : null, h('span', { class: 'feed__when' }, timeEl(x.at, { relative: true })), flag));
    };
    const paintFeed = () => {
      const feed = feedOf().reverse();
      mount(feedSlot,
        feed.length ? h('ol', { class: 'feed', 'aria-label': 'Notes and changes, newest first' }, feed.map(feedItem)) : h('p', { class: 'quiet' }, 'Nobody has written anything yet.'),
        inv.activity_truncated === true ? h('p', { class: 'note' }, 'Older activity is in the audit trail.') : null);
    };

    // What to do next, from the record. Each step does its thing in place.
    const paintNext = () => {
      const steps = nextSteps(inv, { status: state.status, assignee: state.assignee, fresh: freshKnown && fresh ? fresh.rows.reduce((n, r) => n + r.n, 0) : null, canWrite, meId, rules });
      const act = (label, fn) => { const b = h('button', { class: ['btn', 'btn--sm'], type: 'button' }, label); b.addEventListener('click', fn); return b; };
      const row = {
        reopen: () => ['Its sources came back after it was closed.', act('Reopen it', () => setField('status', 'open'))],
        take: () => ['Nobody has it.', act('Assign it to me', () => setField('assignee', meId))],
        note: () => ['Nothing is written down yet.', act('Write a note', () => root.querySelector('#note-text')?.focus())],
        check: (x) => [[x.rule ? h('code', { class: 'nextup__rule' }, x.rule) : null, x.text], null],
        watch: () => ['Read through, and only waiting for more?', act('Set to monitoring', () => setField('status', 'monitoring'))],
        close: () => ['Nothing newer has come in.', act('Close it', () => setField('status', 'closed'))],
      };
      mount(nextSlot, steps.length ? h('ul', { class: 'nextup' }, steps.map((x) => { const [text, control] = row[x.key](x); return h('li', { class: 'nextup__item' }, h('p', null, text), control); })) : h('p', { class: 'quiet' }, archived ? 'It is archived. The evidence and the notes stay, and nothing changes until it is restored.' : state.status === 'closed' ? 'It is closed. The evidence and the notes stay.' : 'Nothing is waiting for you.'));
    };

    // The server answers every change with the whole investigation.
    const settle = (res) => {
      if (!res || typeof res !== 'object') return;
      inv = res;
      if (Array.isArray(res.event_ids)) { eventIds = [...res.event_ids]; paintEvidenceCount(); }
      paintStates();
      if (res.updated_at) mount(updated, timeEl(res.updated_at));
      paintKnown();
      paintNew();
      paintNext();
      paintFeed();
    };

    // ---- Status, assignee, priority ------------------------------------------
    const statusSlot = h('div', { class: 'casebar__field' });
    const prioritySlot = h('div', { class: 'casebar__field' });
    const assigneeSlot = h('div', { class: 'casebar__field' });
    let options = assigneeOptions({ meId, meName, current: state.assignee || null, currentName: inv.assignee_name || '' });
    const label = (text, target) => (target ? h('label', { class: 'casebar__label', for: target }, text) : h('span', { class: 'casebar__label', 'aria-hidden': canWrite ? 'true' : null }, text));
    const paintStatus = () => mount(statusSlot, label('Status'), canWrite
      ? segmented({ label: 'Status', options: STATUS_FLOW.map((s) => [s, STATUS_WORDS[s].label]), value: state.status, onChange: (s) => setField('status', s) })
      : h('strong', null, STATUS_WORDS[state.status]?.label || labelFor(state.status || 'unknown')));
    const paintPriority = () => mount(prioritySlot, label('Priority'), canWrite
      ? segmented({ label: 'Priority', options: PRIORITIES.map((p) => [p, labelFor(p)]), value: state.priority, onChange: (p) => setField('priority', p) })
      : h('strong', null, labelFor(state.priority || 'unknown')));
    const paintAssignee = () => {
      if (!canWrite) {
        mount(assigneeSlot, label('Assigned to'), h('strong', null, state.assignee ? assigneeName({ ...inv, assignee: state.assignee }, options) : 'Nobody'));
        return;
      }
      const select = h('select', { class: 'select', id: 'ws-assignee', name: 'assignee' }, options.map(([v, text]) => h('option', { value: v, selected: v === state.assignee }, text)));
      select.addEventListener('change', () => setField('assignee', select.value, select));
      mount(assigneeSlot, label('Assigned to', 'ws-assignee'), select);
    };

    const LABEL = { status: 'Status', priority: 'Priority', assignee: 'Assignee' };
    const paintAll = () => { paintStatus(); paintPriority(); paintAssignee(); paintNext(); };
    async function setField(field, value, control) {
      const before = state[field];
      if (value === before) return;
      state[field] = value;
      paintAll();
      try {
        settle(await ctx.api.updateInvestigation(id, { [field]: field === 'assignee' ? (value || null) : value }));
        const said = field === 'assignee'
          ? (value ? `Assigned to ${options.find(([v]) => v === value)?.[1] || value}.` : 'Now unassigned.')
          : `${LABEL[field]} set to ${field === 'status' ? STATUS_WORDS[value]?.label || value : labelFor(value)}.`;
        toast('ok', said);
      } catch (err) {
        state[field] = before;
        paintAll();
        if (control) control.value = before;
        failed(err, `The ${LABEL[field].toLowerCase()} change`);
      }
    }
    paintAll();
    if (has.assignee && canWrite) {
      loadAssignees(ctx).then((list) => {
        if (ctx.signal?.aborted) return;
        options = assigneeOptions({ assignees: list, meId, meName, current: state.assignee || null, currentName: inv.assignee_name || '' });
        paintAssignee();
      });
    }

    let renameBtn = null;
    if (canWrite) {
      renameBtn = h('button', { class: 'btn', type: 'button' }, 'Rename');
      renameBtn.addEventListener('click', async () => {
        let next = '';
        await openDialog({
          title: 'Rename the case',
          build: () => inputField({ label: 'Title', name: 'title', value: state.title, maxlength: 200, required: true }),
          submitLabel: 'Rename',
          onSubmit: (form) => {
            next = form.elements.title.value.trim();
            if (!next) throw new Error('A title is required.');
            return next;
          },
        });
        if (!next || next === state.title) return;
        const before = state.title;
        state.title = next;
        titleText.textContent = next;
        try {
          settle(await ctx.api.updateInvestigation(id, { title: next }));
          ctx.setTitle?.(next);
          toast('ok', 'Renamed.');
        } catch (err) {
          state.title = before;
          titleText.textContent = before;
          failed(err, 'The new title');
        }
      });
    }

    // ---- Evidence, by source -------------------------------------------------
    // Whether the evidence will still be here later, and what can be done
    // where it will not. Said once when all of it is kept.
    function ledgerView(l) {
      if (!l?.total) return null;
      const troubled = ['altered', 'gone', 'indexed'].filter((k) => l.by[k].length);
      if (!troubled.length) return h('p', { class: 'ledger' }, icon('lock', { size: 'sm' }), h('span', null, ledgerText(l, caseTally(inv, { total: eventIds.length })), l.total === 1 ? ' It stays readable here when the console forgets older events.' : ' They stay readable here when the console forgets older ones.'));
      const reasons = (list) => [...new Set(list.map((e) => e.reason).filter(Boolean))].map((r) => EVIDENCE_REASONS[r]);
      let retry = null;
      if (l.retry.length && canWrite) {
        retry = h('button', { class: ['btn', 'btn--sm'], type: 'button' }, 'Try to keep copies again');
        retry.addEventListener('click', async () => {
          retry.disabled = true;
          const before = l.by.kept.length;
          try {
            for (const eid of l.retry) settle(await ctx.api.attachEvent(id, eid));
          } catch (err) {
            failed(err, 'The copy');
            retry.disabled = false;
            return;
          }
          const now = evidenceLedger(inv)?.by.kept.length || 0;
          toast(now > before ? 'ok' : 'error', now > before ? `${now - before} more kept with this case.` : 'No more copies could be kept. The reason has not changed.');
        });
      }
      return h('div', { class: ['ledger', 'ledger--list'] }, h('p', null, h('strong', null, ledgerText(l))),
        h('dl', { class: 'ledger__states' }, troubled.map((k) => [
          h('dt', null, `${tallyText((Array.isArray(inv.events) ? inv.events : []).filter((e) => l.by[k].some((x) => x.id === e.id)), l.by[k].length)} ${EVIDENCE_STATES[k].short}`),
          h('dd', null, EVIDENCE_STATES[k].text, reasons(l.by[k]).length ? ` Why: ${reasons(l.by[k]).join('; ')}.` : '',
            k === 'gone' ? ` ${l.by.gone.every((e) => e.searched) ? 'The stored evidence was searched when the console started, and it is not there.' : 'It may still be in the stored evidence: aegismesh inspect can look.'}` : '')])),
        retry);
    }

    // The case may hold the last copy, so nothing is removed before the
    // server agrees. Which events it would refuse cannot be known here.
    const detachAsking = async (eid, rowEl) => {
      const res = await confirmAction({
        title: 'Detach this event?',
        consequence: evidenceLedger(inv)
          ? 'Any copy of it kept with this case is removed too. If no other copy can be found, the event is gone for good, and the server allows that only to someone who may delete cases.'
          : 'It leaves this case. It can be attached again only while the console can still read it.',
        targetLabel: 'Event', target: eid, confirmLabel: 'Detach', danger: true,
        onConfirm: () => ctx.api.detachEvent(id, eid),
        refuse: detachRefusal, refusal: { what: 'detaching it' },
      });
      if (!res) return;
      rowEl?.remove();
      settle(res);
      toast('ok', 'Evidence detached.');
    };
    const detach = async (eid, rowEl) => {
      // Without a question only when the record says there is no copy here,
      // and says so again when asked now: one may have been stored since, by
      // a retry, another tab or a colleague.
      if (detachAsks(inv, eid)) return detachAsking(eid, rowEl);
      const now = await readNow();
      if (Array.isArray(now?.event_ids) && !now.event_ids.includes(eid)) {
        rowEl?.remove();
        toast('ok', 'Someone had already detached it.');
        return undefined;
      }
      if (!now || detachAsks(now, eid)) return detachAsking(eid, rowEl);
      const index = eventIds.indexOf(eid);
      const parent = rowEl?.parentNode;
      const nextSibling = rowEl?.nextSibling;
      eventIds = eventIds.filter((x) => x !== eid);
      rowEl?.remove();
      paintEvidenceCount();
      try {
        settle(await ctx.api.detachEvent(id, eid));
        toast('ok', 'Evidence detached. Attach it again from the event if you need it back.');
      } catch (err) {
        if (!eventIds.includes(eid)) eventIds.splice(Math.max(0, index), 0, eid);
        if (parent && rowEl) parent.insertBefore(rowEl, nextSibling);
        paintEvidenceCount();
        const why = detachRefusal(err);
        if (why) toast('error', why, { timeout: 15000 });
        else failed(err, 'Detaching the event');
      }
      return undefined;
    };
    const detachBtn = (eid, what) => {
      // Neutral, not danger red: detaching is undone by attaching again.
      const b = h('button', { class: ['btn', 'btn--ghost', 'btn--sm'], type: 'button', 'aria-label': `Detach ${what}` }, 'Detach');
      b.addEventListener('click', async () => {
        if (b.disabled) return;
        b.disabled = true;
        try { await detach(eid, b.closest('li')); } catch (err) { if (err?.name !== 'AbortError') throw err; } finally { b.disabled = false; }
      });
      return b;
    };
    const groups = groupEvidence(events);
    const evidenceGroup = (g, i) => {
      const log = eventLog(g.events.slice(0, LISTED), { label: `Events from ${g.source || 'an unknown source'}, newest first`, origin: false, source: false, hrefOf: eventPage, extra: canWrite || has.evidence ? (e) => [stateChip(e.id), canWrite ? detachBtn(e.id, `event ${e.id}`) : null] : null });
      const rest = g.events.slice(LISTED);
      const more = rest.length ? h('button', { class: ['btn', 'btn--quiet', 'btn--sm'], type: 'button' }, `Show all ${formatCount(g.events.length)}`) : null;
      more?.addEventListener('click', () => { log.append(rest); more.remove(); });
      const track = i < DRAWN && g.events.length > 1 ? sessionTrackView(evidenceTrack(g, `${id}-${i}`), { compact: true, stepHref: (ev) => href('events', ev.event_id) }) : null;
      return h('section', { class: 'evgroup', 'aria-label': `Evidence from ${g.source || 'an unknown source'}` },
        h('div', { class: 'evgroup__head' },
          h('h3', null, g.source ? h('a', { href: href('sources', g.source), title: 'Everything this source did' }, sourceName(g.source, { max: 48 })) : 'No source recorded'),
          h('span', { class: 'note' }, tallyText(g.events, g.events.length)), sevChip(g.maxSeverity)),
        track ? h('div', { class: 'here' }, track.el) : null,
        log.el, more);
    };

    // ---- Notes composer ------------------------------------------------------
    let composer = null;
    if (canWrite) {
      const area = h('textarea', { class: 'textarea', id: 'note-text', name: 'text', maxlength: NOTE_MAX, rows: 4, prop: { value: '' }, 'aria-describedby': 'note-count note-plain' });
      const count = h('span', { class: 'field__hint', id: 'note-count' }, `0 / ${NOTE_MAX}`);
      const paintCount = () => { count.textContent = `${Array.from(area.value).length} / ${NOTE_MAX}`; };
      area.addEventListener('input', paintCount);
      const submit = h('button', { class: ['btn', 'btn--primary'], type: 'submit' }, 'Add note');
      composer = h('form', { class: ['stack', 'composer'] },
        h('label', { class: 'field__label', for: 'note-text' }, 'What did you check, and what did you find?'),
        area,
        h('p', { class: 'composer__foot' }, count, h('span', { class: 'muted', id: 'note-plain' }, 'Plain text: formatting marks stay as typed. Everyone with access reads it.')),
        h('div', { class: 'btn-row' }, submit));
      let busy = false;
      composer.addEventListener('submit', async (e) => {
        e.preventDefault();
        const t = area.value.trim();
        if (!t || busy) return;
        busy = true;
        const pending = { author: meName || 'you', text: t, time: new Date().toISOString(), pending: true };
        pendingNotes.push(pending);
        paintFeed();
        area.value = '';
        paintCount();
        submit.disabled = true;
        try {
          const res = await ctx.api.addNote(id, t);
          pendingNotes.splice(pendingNotes.indexOf(pending), 1);
          settle(res);
          toast('ok', 'Note added.');
        } catch (err) {
          pendingNotes.splice(pendingNotes.indexOf(pending), 1);
          paintFeed();
          // Give the text back so nothing typed is lost.
          area.value = t;
          paintCount();
          failed(err, 'The note');
        } finally {
          submit.disabled = false;
          busy = false;
        }
      });
    }

    // ---- What arrived since, and what the rules suggest ----------------------
    freshEvidence(ctx, inv, ctx.signal).then((f) => {
      if (ctx.signal?.aborted) return;
      fresh = f;
      freshKnown = true;
      paintNew();
      paintNext();
    }).catch(() => {});
    Promise.resolve(ctx.api.rules?.({ signal: ctx.signal })).then((r) => {
      if (ctx.signal?.aborted || !Array.isArray(r?.rules)) return;
      rules = r.rules;
      paintNext();
    }).catch(() => {});

    // ---- The end of a case: archive, restore, delete ---------------------------
    const mayWrite = ctx.can('investigations.write');
    const act = (label, cls, fn) => { const b = h('button', { class: ['btn', cls], type: 'button' }, label); b.addEventListener('click', () => Promise.resolve(fn()).catch((err) => { if (err?.name !== 'AbortError') throw err; })); return b; };
    const notesKept = () => (Array.isArray(inv.notes) ? inv.notes.length : 0);
    let archiveBtn = null;
    let restoreBtn = null;
    let deleteBtn = null;
    if (has.archive && mayWrite && !archived) {
      archiveBtn = act('Archive', 'btn--quiet', async () => {
        await readNow(); // the sentence below is about the case as it is now
        const done = await confirmAction({
          title: 'Archive this case?',
          consequence: `It leaves the list and becomes read-only. ${eventIds.length ? 'Its evidence and notes stay' : 'Its notes stay'}, and it can be restored.${inv.status === 'closed' ? '' : ' It is not closed yet.'}`,
          targetLabel: 'Case', target: state.title, confirmLabel: 'Archive', danger: false,
          onConfirm: () => ctx.api.archiveInvestigation(id),
          refuse: (err) => (err?.status === 409 ? `The archive is full (${err.message}). Delete an archived case first.` : ''),
        });
        if (!done) return;
        toast('ok', 'Archived.', { action: { label: 'See the archive', href: href('investigations', { archived: '1' }) } });
        ctx.rerender();
      });
    }
    if (archived && mayWrite) {
      restoreBtn = act('Restore', 'btn--primary', async () => {
        restoreBtn.disabled = true;
        try {
          await ctx.api.restoreInvestigation(id);
          toast('ok', 'Restored. It can be changed again.');
          ctx.rerender();
        } catch (err) {
          restoreBtn.disabled = false;
          toast('error', err?.status === 409 ? `It could not be restored: ${err.message}` : `It could not be restored. ${err?.message || ''}`.trim());
        }
      });
    }
    if (archived && ctx.can('investigations.delete')) {
      deleteBtn = act('Delete for good', 'btn--danger', async () => {
        // Two requests come before the dialog. Not disabled: focus returns here.
        if (deleteBtn.getAttribute('aria-busy')) return;
        deleteBtn.setAttribute('aria-busy', 'true');
        try { await askDelete(); } finally { deleteBtn.removeAttribute('aria-busy'); }
      });
    }
    async function askDelete() {
      // What will be destroyed is named, so it has to be what is there now.
      const now = await readNow();
      if (!now) { toast('error', 'The case could not be read as it is now, so nothing was deleted. Try again.'); return; }
      if (!isArchived(now)) { toast('error', 'Someone restored this case in the meantime. Nothing was deleted.'); ctx.api.forgetReads?.(); ctx.rerender(); return; }
      // Which copies are the last ones is looked up now, for this dialog.
      let check = null;
      let unchecked = '';
      if (ctx.api.investigationDeletion) {
        try {
          check = readDeletion(await ctx.api.investigationDeletion(id, { signal: ctx.signal }));
        } catch (err) {
          if (err?.name === 'AbortError') throw err;
          if (err?.status !== 404) unchecked = describeError(err).detail;
        }
      }
      const ledger = evidenceLedger(now);
      const kept = check?.kept ?? ledger?.by.kept.length ?? 0;
      // The copies in the server's own split when that is what is kept.
      const copies = check?.events != null && check.signals != null && check.events + check.signals === kept
        ? caseTally({ visitor_events: check.events, tool_signals: check.signals }, { total: kept })
        : tallyText((Array.isArray(now.events) ? now.events : []).filter((e) => ledger?.by.kept.some((x) => x.id === e.id)), kept);
      const alone = ledger ? ledger.by.altered.length : 0;
      // As it reads on the page, which is how it will be typed.
      const named = String(now.title || state.title || '').replace(/\s+/g, ' ').trim() || 'delete';
      const done = await confirmAction({
        title: 'Delete this case for good?',
        consequence: `Nobody can bring it back. ${[kept ? `The copies of ${copies} kept with it` : '', notesKept() ? plural(notesKept(), 'note') : ''].filter(Boolean).join(' and ') || 'Its record'} will be destroyed.`,
        details: check ? (check.grave ? banner('danger', 'Not all of it exists elsewhere', check.note, check.asOf ? ` Checked ${formatDateTime(check.asOf)}.` : '') : check.note ? h('p', { class: 'note' }, check.note, check.asOf ? ` Checked ${formatDateTime(check.asOf)}.` : '') : null)
          : unchecked ? banner('danger', 'It was not checked whether other copies exist', `${unchecked} Treat the copies in this case as the only ones, or close this and try again.`)
            : kept || alone ? h('p', { class: 'note' }, 'Events that are still in the stored evidence stay there. An event whose only copy is in this case is lost.') : null,
        targetLabel: 'Case', target: named, typed: named, confirmLabel: 'Delete for good',
        onConfirm: () => ctx.api.deleteInvestigation(id),
        refuse: (err) => (err?.reason === 'not_archived' ? 'Someone restored it in the meantime. Archive it again to delete it.' : ''),
        refusal: { what: 'deleting this case' },
      });
      if (!done) return;
      const gone = done.released || {};
      toast('ok', `Case deleted, with ${Number(gone.kept_events) === kept && kept ? `its copies of ${copies}` : plural(Number(gone.kept_events) || 0, 'kept copy', 'kept copies')} and ${plural(Number(gone.notes) || 0, 'note')}.`);
      ctx.navigate(href('investigations', { archived: '1' }));
    }
    const summaryBtn = act('Short summary', archived ? '' : 'btn--primary', () => openSummary({
      conclusion: lastConclusion(inv),
      from: lastConclusion(inv) ? 'Taken from the last note. Change it to say what you make of it and what you will do next.' : '',
      compose: (conclusion) => caseSummary({ ...inv, event_ids: eventIds, event_count: eventIds.length }, { conclusion, title: state.title, status: state.status, priority: state.priority, assignee: state.assignee ? assigneeName({ ...inv, assignee: state.assignee }, options) : '' }),
    }));

    paintKnown();
    paintNew();
    paintFeed();
    const origin = normalizeOrigin(inv.origin);
    const from = origin ? [', from ', h('a', { class: 'lead-link', href: origin.kind === 'campaign' ? href('campaigns', origin.id) : href('sessions', origin.id) }, origin.kind === 'campaign' ? 'a campaign' : 'a visit')] : null;
    mount(root,
      pageHead({
        crumbs: [archived ? ['Archived cases', href('investigations', { archived: '1' })] : ['Cases', '#/investigations'], ['Case', null]],
        title: titleText,
        lead: [archived ? h('strong', null, `Archived ${formatRelative(inv.archived_at)}${inv.archived_by ? ` by ${inv.archived_by}` : ''}, read-only. `) : null, `Opened by ${inv.created_by || 'unknown'} ${formatRelative(inv.created_at)}`, from, '.'],
        actions: [restoreBtn, summaryBtn, renameBtn, archiveBtn, deleteBtn],
        about: [
          ['Severity and priority', 'Severity is what the rules gave the events, up to critical. Priority is what your team chose for the work, up to high. Neither follows the other.'],
          ['Changes', 'They apply at once and are audited. There is no edit lock: if two people change the same field, the last change wins, and the activity shows both.'],
          ['What is known', `From the attached events that can be read, ${summaryOf(inv).computed ? 'worked out in your browser' : 'worked out by the server'}. The drawing shows attached evidence only, not everything the source did.`],
          ['What is new', 'Events its sources sent after the newest one attached from each. They join the case only when someone attaches them. “New” on a note or a change means someone else added it after you last opened the case in this browser.'],
          has.evidence ? ['Kept evidence', 'Attaching an event stores a copy with the case, checked against its hash each time it is opened. It stays when the console forgets older events, and when stored evidence is cleaned up.'] : null,
          ['Notes', 'Plain text: what you type is what everyone reads. Note bodies are never written to the audit trail.'],
          ['Summary and files', 'The short summary is for a message: your conclusion, then the facts. The full report carries the notes and every attached event. Every download is recorded.'],
        ],
      }),
      h('div', { class: 'casebar', role: 'group', 'aria-label': 'Case state' }, statusSlot, has.assignee ? assigneeSlot : null, prioritySlot),
      h('div', { class: 'story-layout' },
        h('div', { class: 'casemain' },
          section('new', 'What is new', null, newSlot),
          h('div', { class: ['area', 'area--list'] },
            section('known', 'What we know', groups.some((g) => g.events.length > 1) ? h('span', null, trackKey()) : null, knownSlot),
            groups.length ? groups.map(evidenceGroup) : h('p', { class: ['quiet', 'evgroup'] }, !eventIds.length ? (canWrite ? 'No evidence yet. Add it from any event, or open a case from a visit or a campaign.' : 'No evidence is attached.') : 'None of its events can be read here.'),
            h('p', { class: 'evgroup__foot' }, evidenceCount),
            missing.length ? h('details', { class: ['fold', 'evgroup'] },
              h('summary', null, `${plural(missing.length, 'event')} can no longer be read here`),
              h('p', { class: 'note' }, 'The ids stay on the case. ', h('code', null, 'aegismesh inspect'), ' can look for them in the stored evidence.'),
              h('ul', { class: 'plain-list' }, missing.map((eid) => h('li', { class: 'btn-row' }, copyable(eid, { label: 'event id' }), stateChip(eid), canWrite ? detachBtn(eid, `event ${eid}`) : null)))) : null)),
        h('div', { class: ['story-side', 'caseside'] },
          h('section', { class: ['side', 'caseside__next'] }, h('h2', null, 'Next'), nextSlot),
          h('section', { class: 'side' }, h('h2', null, 'Notes and changes'), composer, feedSlot),
          h('section', { class: 'side' }, h('h2', null, 'Take it with you'), downloadActions(ctx, { scope: { investigation: inv.id }, report: () => ctx.api.investigationReport(inv.id), covers: 'the attached evidence' })),
          h('section', { class: 'side' }, h('h2', null, 'Record'), kv([
            ['Case id', copyable(inv.id, { label: 'case id' })],
            ['Opened', formatDateTime(inv.created_at)],
            ['Updated', updated],
            origin ? [origin.kind === 'campaign' ? 'Campaign' : 'Visit', h('code', { class: 'hash' }, origin.id)] : null,
          ])))));
    paintStates();
  },
};
