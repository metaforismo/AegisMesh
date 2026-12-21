// Pieces shared by several screens.

import { h } from '../lib/dom.js';
import { href } from '../lib/route.js';
import { PRIORITIES } from '../lib/taxonomy.js';
import { describeOrigin, originQuery } from '../lib/origin.js';
import { banner, link, chip, openDialog, inputField, selectField, labelFor, badge, empty } from '../ui/components.js';

// Empty state for a 404 while tenants are in play. Another tenant's objects
// answer exactly like absent ones (no existence probe crosses tenants), so
// the console cannot tell which it was and says both. `info` is tenantInfo().
export function notFoundInTenant(info) {
  return empty(
    `Not found in tenant ${info.active}`,
    `This session acts in tenant ${info.active} only. The link may point at something in another tenant, which answers exactly like something that does not exist, or the item aged out of the in-memory index.${info.canSwitch ? ' To look elsewhere, switch tenant from the top bar.' : ''}`,
    link(href('overview'), 'Go to the field'),
    { icon: 'tenant' });
}

// `accepting`: this node is a hub that accepts forwarded evidence. Such a hub
// reports history "unavailable" because forwarded copies are indexed live
// only; the forwarded-evidence note on the same screen already says so, so
// the encryption explanation is shown only when storage is encrypted.
export function historyBanner(node, { accepting = false } = {}) {
  const history = node?.index?.history;
  if (history === 'unavailable' && accepting && node?.storage?.encrypted !== true) return null;
  if (history === 'truncated') {
    return banner('warn', 'Index history is truncated',
      h('p', null, 'The in-memory index holds the newest events only. Older evidence is still on disk; use ', h('code', null, 'aegismesh inspect'), ' to read it.'));
  }
  if (history === 'unavailable') {
    return banner('warn', 'Showing events since process start only',
      'Evidence at rest is encrypted and the runtime holds no read identity, so stored history cannot be indexed.');
  }
  return null;
}

// ---- Origin (forwarded evidence on a hub) -----------------------------------

// Full-page link to one event, pinned to its origin.
export function eventHref(ev) {
  const q = originQuery(ev);
  return q.node ? href('events', ev.id, q) : href('events', ev.id);
}

// Whether this node's lists should carry an origin column, and the fleet
// status that decided it. /fleet is cheap and cached; a failure only means
// the column is decided by the rows themselves.
export async function originContext(ctx, signal = ctx.signal) {
  const fleet = ctx.api.fleet ? await ctx.api.fleet({ signal }).catch(() => null) : null;
  return { fleet, accepting: fleet?.hub?.accept_evidence === true };
}

// "This node", or the forwarding node's name with its short id. Node names
// come from the hub's registry and are shown as identifiers, never markup.
// `stack` puts the short id under the name, for dense tables.
export function originLabel(node, { link: withLink = true, stack = false } = {}) {
  const o = describeOrigin(node);
  const cls = ['origin', stack ? 'origin--stack' : ''];
  if (o.local) return h('span', { class: [...cls, 'origin--local'] }, 'This node');
  const parts = [h('code', { class: 'origin__name' }, o.name), o.short ? h('span', { class: ['muted', 'origin__id'] }, o.short) : null];
  return withLink && o.linkable
    ? h('a', { class: cls, href: href('fleet', 'nodes', o.id), title: `${o.name} · fleet node ${o.id}` }, ...parts)
    : h('span', { class: cls, title: o.id || null }, ...parts);
}

// Seeded demo data says so wherever an event is shown (`synthetic: true`
// on the summary; observed events omit the field). Interface text.
export function syntheticChip() {
  return h('span', { class: ['chip', 'chip--synthetic'], title: 'Seeded by aegismesh demo, not observed by a sensor' }, 'Synthetic');
}

// `max` caps the chips shown (the rest are counted as "+N"); list rows use
// a small cap so a row stays two lines tall.
export function ruleChips(ids, filterHref, { max = 4 } = {}) {
  const list = Array.isArray(ids) ? ids : [];
  if (!list.length) return h('span', { class: 'muted' }, '—');
  const n = Math.max(1, Math.floor(Number(max)) || 4);
  return h('span', { class: 'chip-row' }, list.slice(0, n).map((id) => chip(id, { mono: true })), list.length > n ? chip(`+${list.length - n}`) : null);
}

const STATUS_BADGE = { open: 'info', monitoring: 'warn', closed: 'neutral' };

export function statusBadge(status) {
  return badge(STATUS_BADGE[status] || 'neutral', labelFor(status || 'unknown'));
}

export function priorityChip(priority) {
  return chip(`${labelFor(priority || 'unknown')} priority`);
}

export async function newInvestigationDialog(ctx, { eventIds = [] } = {}) {
  return openDialog({
    title: eventIds.length ? 'New investigation with this evidence' : 'New investigation',
    submitLabel: 'Create',
    build: () => [
      inputField({ label: 'Title', name: 'title', maxlength: 200, required: true, hint: 'Operator text. Avoid pasting secrets: titles appear in lists for every viewer.' }),
      selectField({ label: 'Priority', name: 'priority', value: 'medium', options: PRIORITIES.map((p) => [p, labelFor(p)]) }),
      eventIds.length ? h('p', { class: 'muted' }, `${eventIds.length === 1 ? 'One event' : `${eventIds.length} events`} will be attached.`) : null,
    ],
    onSubmit: async (form) => {
      const title = form.elements.title.value.trim();
      if (!title) throw new Error('A title is required.');
      return ctx.api.createInvestigation({ title, priority: form.elements.priority.value, event_ids: eventIds });
    },
  });
}

// Attach one event to an existing investigation (or start a new one).
export async function attachDialog(ctx, eventId) {
  const list = await ctx.api.investigations('', { signal: ctx.signal });
  const candidates = (list.investigations || []).filter((i) => i.status !== 'closed');
  if (!candidates.length) return newInvestigationDialog(ctx, { eventIds: [eventId] });
  return openDialog({
    title: 'Add to investigation',
    submitLabel: 'Attach',
    build: () => [
      selectField({
        label: 'Investigation', name: 'inv', value: candidates[0].id,
        options: candidates.map((i) => [i.id, `${i.title} (${labelFor(i.status)})`]),
      }),
      h('p', { class: 'muted' }, 'Closed investigations are not listed. Attaching records an audit entry.'),
    ],
    onSubmit: (form) => ctx.api.attachEvent(form.elements.inv.value, eventId),
  });
}
