// One investigation: the surface someone comes back to every day. What is
// new since they were here comes first, then what is known, drawn and listed
// by source; beside it what to do next, and what people wrote, newest first.
//
// Edits are optimistic: the page changes at once, the request runs, and on
// failure the change is rolled back and the operator is told why. The
// server's answer (the whole investigation) then redraws the notes and the
// facts. An older server has no assignee, activity, summary or origin: the
// page draws what it has and computes the summary from the events.

import { h, mount } from '../lib/dom.js';
import { href } from '../lib/route.js';
import { PRIORITIES } from '../lib/taxonomy.js';
import { formatCount, formatDateTime, formatRelative } from '../lib/format.js';
import {
  STATUS_FLOW, STATUS_WORDS, MAX_EVIDENCE, normalizeOrigin, workspaceFeatures, summaryOf, groupEvidence, mergeFeed,
  activityWords, assigneeOptions, eligibleAssignees, assigneeName, readCaseSeen, writeCaseSeen, isNews, evidenceTrack, nextSteps,
} from '../lib/workspace.js';
import { isMissingEndpoint, plural } from '../lib/insight.js';
import { BUILTIN_PERMS } from '../lib/perms.js';
import { pageHead, kv, sevChip, evidence, toast, openDialog, inputField, timeEl, labelFor, copyable, segmented } from '../ui/components.js';
import { sessionTrackView, trackKey } from '../ui/track.js';
import { eventLog, eventPage } from '../ui/eventlog.js';
import { ruleChips } from './shared.js';
import { downloadActions } from '../ui/downloads.js';
import { freshEvidence, freshList, knownText } from '../ui/casebrief.js';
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

const section = (id, title, aside, ...body) => h('section', { class: ['casesec', `casesec--${id}`], 'aria-labelledby': `case-${id}` },
  h('div', { class: 'area__head' }, h('h2', { id: `case-${id}` }, title), aside), body);

export default {
  title: 'Investigation',
  async render(root, ctx) {
    const id = ctx.route.params.id;
    let inv = await ctx.api.investigation(id, { signal: ctx.signal });
    ctx.setTitle?.(inv?.title || '');
    const canWrite = ctx.can('investigations.write');
    const has = workspaceFeatures(inv);
    const meId = ctx.me?.id || '';
    const meName = ctx.me?.name || ctx.session?.principal?.name || '';
    const events = Array.isArray(inv.events) ? inv.events : [];
    const indexed = new Set(events.map((e) => e.id));
    let eventIds = [...(inv.event_ids || [])];
    const missing = eventIds.filter((eid) => !indexed.has(eid));
    const state = { title: inv.title || '(untitled)', status: inv.status, priority: inv.priority, assignee: inv.assignee || '' };
    const pendingNotes = [];
    // When this browser last showed the case; now is remembered for next time.
    const seenAt = readCaseSeen(storage())[id] || '';
    writeCaseSeen(storage(), id, new Date().toISOString());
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
    const paintEvidenceCount = () => { evidenceCount.textContent = eventIds.length ? `${formatCount(eventIds.length)} of at most ${MAX_EVIDENCE} events` : ''; };
    paintEvidenceCount();

    const paintKnown = () => {
      const s = summaryOf(inv);
      mount(knownSlot,
        h('p', { class: 'known' }, s.maxSeverity ? [sevChip(s.maxSeverity), ' '] : null, knownText({ ...inv, event_ids: eventIds, event_count: eventIds.length })),
        s.ruleIds.length ? h('p', { class: 'known__rules' }, ruleChips(s.ruleIds, undefined, { max: 12 })) : null);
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
          h('p', { class: 'note-text' }, x.text));
      }
      return h('li', { class: ['feed__item', 'feed__item--activity'] },
        h('p', { class: 'feed__line' }, h('bdi', null, x.actorName), ` ${activityWords(x.kind).verb}`, x.detail ? `: ${x.detail}` : null, h('span', { class: 'feed__when' }, timeEl(x.at, { relative: true })), flag));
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
        check: (x) => [[h('code', { class: 'nextup__rule' }, x.rule), x.text], null],
        watch: () => ['Read through, and only waiting for more?', act('Set to monitoring', () => setField('status', 'monitoring'))],
        close: () => ['Nothing newer has come in.', act('Close it', () => setField('status', 'closed'))],
      };
      mount(nextSlot, steps.length ? h('ul', { class: 'nextup' }, steps.map((x) => { const [text, control] = row[x.key](x); return h('li', { class: 'nextup__item' }, h('p', null, text), control); })) : h('p', { class: 'quiet' }, state.status === 'closed' ? 'It is closed. The evidence and the notes stay.' : 'Nothing is waiting for you.'));
    };

    // The server answers every change with the whole investigation.
    const settle = (res) => {
      if (!res || typeof res !== 'object') return;
      inv = res;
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
          title: 'Rename investigation',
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
    const detach = async (eid, rowEl) => {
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
        eventIds.splice(Math.max(0, index), 0, eid);
        if (parent && rowEl) parent.insertBefore(rowEl, nextSibling);
        paintEvidenceCount();
        failed(err, 'Detaching the event');
      }
    };
    const detachBtn = (eid, what) => {
      // Neutral, not danger red: detaching is undone by attaching again.
      const b = h('button', { class: ['btn', 'btn--ghost', 'btn--sm'], type: 'button', 'aria-label': `Detach ${what}` }, 'Detach');
      b.addEventListener('click', () => detach(eid, b.closest('li')));
      return b;
    };
    const groups = groupEvidence(events);
    const evidenceGroup = (g, i) => {
      const log = eventLog(g.events.slice(0, LISTED), { label: `Events from ${g.source || 'an unknown source'}, newest first`, origin: false, source: false, hrefOf: eventPage, extra: canWrite ? (e) => detachBtn(e.id, `event ${e.id}`) : null });
      const rest = g.events.slice(LISTED);
      const more = rest.length ? h('button', { class: ['btn', 'btn--quiet', 'btn--sm'], type: 'button' }, `Show all ${formatCount(g.events.length)}`) : null;
      more?.addEventListener('click', () => { log.append(rest); more.remove(); });
      const track = i < DRAWN && g.events.length > 1 ? sessionTrackView(evidenceTrack(g, `${id}-${i}`), { compact: true, stepHref: (ev) => href('events', ev.event_id) }) : null;
      return h('section', { class: 'evgroup', 'aria-label': `Evidence from ${g.source || 'an unknown source'}` },
        h('div', { class: 'evgroup__head' },
          h('h3', null, g.source ? h('a', { href: href('sources', g.source), title: 'Everything this source did' }, evidence(g.source, { max: 48 })) : 'No source recorded'),
          h('span', { class: 'note' }, plural(g.events.length, 'event')), sevChip(g.maxSeverity)),
        track ? h('div', { class: 'here' }, track.el) : null,
        log.el, more);
    };

    // ---- Notes composer ------------------------------------------------------
    let composer = null;
    if (canWrite) {
      const area = h('textarea', { class: 'textarea', id: 'note-text', name: 'text', maxlength: NOTE_MAX, rows: 4, prop: { value: '' }, 'aria-describedby': 'note-count note-plain' });
      const count = h('span', { class: 'field__hint', id: 'note-count' }, `0 / ${NOTE_MAX}`);
      const preview = h('div', { class: 'note-preview', hidden: true, 'aria-live': 'polite' });
      let mode = 'write';
      const modeSlot = h('div');
      const paintMode = () => {
        mount(modeSlot, segmented({ label: 'Note view', options: [['write', 'Write'], ['preview', 'Preview']], value: mode, onChange: (m) => { mode = m; paintMode(); } }));
        area.hidden = mode !== 'write';
        preview.hidden = mode !== 'preview';
        const t = area.value;
        mount(preview, t.trim() ? h('p', { class: 'note-text' }, t) : h('p', { class: 'muted' }, 'Nothing to preview yet.'));
      };
      const paintCount = () => { count.textContent = `${Array.from(area.value).length} / ${NOTE_MAX}`; };
      area.addEventListener('input', paintCount);
      const submit = h('button', { class: ['btn', 'btn--primary'], type: 'submit' }, 'Add note');
      composer = h('form', { class: ['stack', 'composer'] },
        h('div', { class: 'composer__head' }, h('label', { class: 'field__label', for: 'note-text' }, 'What did you check, and what did you find?'), modeSlot),
        area, preview,
        h('p', { class: 'composer__foot' }, count, h('span', { class: 'muted', id: 'note-plain' }, 'Plain text, read by everyone with access.')),
        h('div', { class: 'btn-row' }, submit));
      paintMode();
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
        mode = 'write';
        paintMode();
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

    paintKnown();
    paintNew();
    paintFeed();
    const origin = normalizeOrigin(inv.origin);
    const from = origin ? [', from ', h('a', { class: 'lead-link', href: origin.kind === 'campaign' ? href('campaigns', origin.id) : href('sessions', origin.id) }, origin.kind === 'campaign' ? 'a campaign' : 'a session')] : null;
    mount(root,
      pageHead({
        crumbs: [['Investigations', '#/investigations'], ['Case', null]],
        title: titleText,
        lead: [`Opened by ${inv.created_by || 'unknown'} ${formatRelative(inv.created_at)}`, from, '.'],
        actions: [renameBtn],
        about: [
          ['Changes', 'They apply at once and are audited. There is no edit lock: if two people change the same field, the last change wins, and the activity shows both.'],
          ['What is known', `From the attached events still in the index, ${summaryOf(inv).computed ? 'worked out in your browser' : 'worked out by the server'}. The drawing shows attached evidence only, not everything the source did.`],
          ['What is new', 'Events its sources sent after the newest one attached from each. They join the case only when someone attaches them. “New” on a note or a change means someone else added it after this browser last showed the case.'],
          ['Notes', 'Plain text: what you type is what everyone reads. Note bodies are never written to the audit trail.'],
          ['Report and files', 'The report carries the notes and the attached events. Indicators are IP sources only, at confidence 15 of 100; a blocklist is a proposal and is never applied. Event files cover the attached local events and are for you to import. Every download is audited.'],
        ],
      }),
      h('div', { class: 'casebar', role: 'group', 'aria-label': 'Case state' }, statusSlot, has.assignee ? assigneeSlot : null, prioritySlot),
      h('div', { class: 'story-layout' },
        h('div', { class: 'casemain' },
          section('new', 'What is new', null, newSlot),
          h('div', { class: ['area', 'area--list'] },
            section('known', 'What we know', groups.some((g) => g.events.length > 1) ? h('span', null, trackKey()) : null, knownSlot),
            groups.length ? groups.map(evidenceGroup) : h('p', { class: ['quiet', 'evgroup'] }, canWrite && !eventIds.length ? 'No evidence yet. Add it from any event, or open a case from a visit or a campaign.' : 'None of its events is in the index.'),
            h('p', { class: 'evgroup__foot' }, evidenceCount),
            missing.length ? h('details', { class: ['fold', 'evgroup'] },
              h('summary', null, `${plural(missing.length, 'event')} aged out of the index`),
              h('p', { class: 'note' }, 'The ids stay on the case. Read the records with ', h('code', null, 'aegismesh inspect'), '.'),
              h('ul', { class: 'plain-list' }, missing.map((eid) => h('li', { class: 'btn-row' }, copyable(eid, { label: 'event id' }), canWrite ? detachBtn(eid, `event ${eid}`) : null)))) : null)),
        h('div', { class: ['story-side', 'caseside'] },
          h('section', { class: ['side', 'caseside__next'] }, h('h2', null, 'Next'), nextSlot),
          h('section', { class: 'side' }, h('h2', null, 'Notes and changes'), composer, feedSlot),
          h('section', { class: 'side' }, h('h2', null, 'Report and files'), downloadActions(ctx, { scope: { investigation: inv.id }, report: () => ctx.api.investigationReport(inv.id), what: 'this investigation', notes: false })),
          h('section', { class: 'side' }, h('h2', null, 'Record'), kv([
            ['Case id', copyable(inv.id, { label: 'case id' })],
            ['Opened', formatDateTime(inv.created_at)],
            ['Updated', updated],
            origin ? [labelFor(origin.kind), h('code', { class: 'hash' }, origin.id)] : null,
          ])))));
  },
};
