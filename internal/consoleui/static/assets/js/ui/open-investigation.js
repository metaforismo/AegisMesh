// "Open a case" (the API calls it an investigation) from a campaign or a
// visit (contract r8, section 2): a title prefilled from the campaign's label or the session's
// source, a priority, the number of events that will be attached, one
// submission at a time, then the new investigation.
//
// On a server without the round-8 route, a session falls back to the
// plain create with the story's local event ids (what the console did
// before); a campaign offers the action only when the server sends its
// member event sample, so there is nothing to fall back to.

import { h } from '../lib/dom.js';
import { href, isOpaqueId } from '../lib/route.js';
import { PRIORITIES, severityRank } from '../lib/taxonomy.js';
import { isMissingEndpoint } from '../lib/insight.js';
import { investigationDraft, createSubmitGuard, caseTally, MAX_EVIDENCE } from '../lib/workspace.js';
import { openDialog, inputField, selectField, labelFor, toast } from './components.js';
import { isEventId } from '../lib/route.js';
import { plural } from '../lib/insight.js';
import { STATUS_WORDS } from '../lib/workspace.js';
import { visitCounts } from '../lib/visit.js';
import { icon } from './icons.js';

export function suggestedPriority(maxSeverity) {
  return severityRank(maxSeverity) >= severityRank('high') ? 'high' : 'medium';
}

// Returns the created investigation (or null when cancelled). `open` is the
// dialog function (tests pass a stand-in).
export async function openInvestigationFrom(ctx, { kind, id, label = '', source = '', eventCount = null, maxSeverity = '', signals = 0, fallbackIds = [] }, { open = openDialog } = {}) {
  const draft = investigationDraft({ kind, label, source, id, eventCount, signals });
  const guard = createSubmitGuard();
  const create = async (title, priority) => {
    const body = { title, priority, max_events: MAX_EVIDENCE };
    try {
      return kind === 'campaign' ? await ctx.api.openCampaignInvestigation(id, body) : await ctx.api.openSessionInvestigation(id, body);
    } catch (err) {
      if (!isMissingEndpoint(err) || kind !== 'session' || !fallbackIds.length) throw err;
      // An older server: the plain create with the story's own event ids.
      return ctx.api.createInvestigation({ title, priority, event_ids: fallbackIds.slice(0, MAX_EVIDENCE) });
    }
  };
  const inv = await open({
    title: kind === 'campaign' ? 'Open a case from this campaign' : 'Open a case from this visit',
    submitLabel: 'Open the case',
    build: () => [
      inputField({ label: 'Title', name: 'title', value: draft.title, maxlength: 200, required: true, hint: 'Prefilled; change it to say what you are looking into. Titles appear in lists for every viewer, so avoid pasting secrets.' }),
      selectField({ label: 'Priority', name: 'priority', value: suggestedPriority(maxSeverity), options: PRIORITIES.map((p) => [p, labelFor(p)]) }),
      h('p', { class: 'dialog__note' }, icon('investigations', { size: 'sm' }), h('span', null, draft.sentence)),
    ],
    onSubmit: (form) => guard.run(() => {
      const title = String(form.elements.title.value || '').trim();
      const priority = PRIORITIES.includes(form.elements.priority.value) ? form.elements.priority.value : 'medium';
      if (!title) throw new Error('A title is required.');
      return create(title, priority);
    }),
  });
  if (!inv?.id || !isOpaqueId(inv.id)) return null;
  const n = Array.isArray(inv.event_ids) ? inv.event_ids.length : 0;
  toast('ok', `Case opened with ${n ? caseTally(inv, { total: n }) : 'nothing'} attached.`);
  ctx.navigate(href('investigations', inv.id));
  return inv;
}

// ---- A visit and the cases that hold it ----------------------------------------

// The open cases a visit's events are already in (contract r11): [] none,
// null when the server withheld them or predates the field.
export function openCasesOf(d) {
  return Array.isArray(d?.cases) ? d.cases.filter((c) => isOpaqueId(c?.id)) : null;
}

// "Already in the case “…”, which holds 16 of these events." One per case.
export function visitCaseLine(d) {
  const cases = openCasesOf(d);
  if (!cases?.length) return null;
  const total = Number(d.event_count) || 0;
  return h('div', { class: 'incase' }, icon('investigations'), h('div', null, cases.slice(0, 3).map((c) => h('p', null, 'Already in ', h('a', { href: href('investigations', c.id) }, h('strong', null, c.title || 'an untitled case')),
    ` (${(STATUS_WORDS[c.status]?.label || 'Open').toLowerCase()}), with ${Number(c.events) >= total ? `all of its events${visitCounts(d).signals ? ' and signals' : ''}` : `${Number(c.events) || 0} of its ${total} events${visitCounts(d).signals ? ' and signals' : ''}`} attached.`)),
  cases.length > 3 ? h('p', { class: 'note' }, `And in ${plural(cases.length - 3, 'other open case')}.`) : null));
}

// The way into that case first; opening another is still possible.
export function visitCaseActions(ctx, d, { primary = true } = {}) {
  const cases = openCasesOf(d) || [];
  const timeline = Array.isArray(d?.timeline) ? d.timeline : [];
  const localIds = [...new Set(timeline.filter((e) => e.node_id === 'local' && isEventId(e.event_id)).map((e) => e.event_id))].slice(0, MAX_EVIDENCE);
  const go = cases.length ? h('a', { class: ['btn', primary ? 'btn--primary' : ''], href: href('investigations', cases[0].id) }, 'Go to the case') : null;
  if (!ctx.can('investigations.write') || !localIds.length) return go;
  const open = h('button', { class: ['btn', primary && !go ? 'btn--primary' : '', go ? 'btn--quiet' : ''], type: 'button' }, go ? 'Open another case' : 'Open a case');
  // Round 8 attaches the visit's events on the server (newest first, at
  // most 200); an older server gets the story's local ids.
  open.addEventListener('click', () => openInvestigationFrom(ctx, {
    kind: 'session', id: d.id, source: String(d.source ?? ''), eventCount: Number(d.event_count) || localIds.length, maxSeverity: d.max_severity, signals: visitCounts(d).signals || 0, fallbackIds: localIds,
  }));
  return [go, open];
}
