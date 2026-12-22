// Investigations: what is on my plate. Open cases first, the chosen one in
// short beside the list: what is known, what its sources sent since, and the
// last note. The list is unpaged, so the filters apply in the browser (an
// older server knows neither the assignee filter nor the field, and then the
// assignee parts are left out).

import { h, mount } from '../lib/dom.js';
import { href, isOpaqueId, withQuery } from '../lib/route.js';
import { INVESTIGATION_STATUSES } from '../lib/taxonomy.js';
import { formatCount, formatRelative, formatDateTime } from '../lib/format.js';
import { plural } from '../lib/insight.js';
import { normalizeInvestigationFilters, filterInvestigations, readListDefault, writeListDefault, eventCountOf, orderCases, casesAnswer, STATUS_WORDS } from '../lib/workspace.js';
import { pageHead, segmented, empty, toast, sevChip } from '../ui/components.js';
import { createListPane } from '../ui/listpane.js';
import { caseBrief, caseHref } from '../ui/casebrief.js';
import { newInvestigationDialog } from './shared.js';

const storage = () => {
  try {
    return globalThis.localStorage || null;
  } catch {
    return null;
  }
};

const ASSIGNEE_WORDS = { anyone: 'Anyone', me: 'Mine', unassigned: 'Unassigned' };

export default {
  title: 'Investigations',
  async render(root, ctx) {
    const store = storage();
    const f = normalizeInvestigationFilters(ctx.route.query, readListDefault(store));
    const res = await ctx.api.investigations('', { signal: ctx.signal });
    const all = Array.isArray(res.investigations) ? res.investigations : [];
    // Round 8 fields: present on every item from a newer server.
    const assignable = all.some((i) => 'assignee' in i) || (!all.length && Boolean(ctx.me));
    const meId = ctx.me?.id || '';
    const filters = assignable ? f : { ...f, assignee: 'anyone' };
    const cases = orderCases(filterInvestigations(all, filters, meId)).filter((i) => isOpaqueId(i.id));
    const go = (patch) => ctx.navigate(withQuery(ctx.route, { open: '', ...patch }));
    const canWrite = ctx.can('investigations.write');

    let create = null;
    if (canWrite) {
      create = h('button', { class: ['btn', 'btn--primary'], type: 'button' }, 'New investigation');
      create.addEventListener('click', async () => {
        const inv = await newInvestigationDialog(ctx);
        if (inv?.id && isOpaqueId(inv.id)) {
          toast('ok', 'Investigation created.');
          ctx.navigate(caseHref(inv.id));
        }
      });
    }

    // "Open with Mine": the default when a link names no assignee.
    let defaultToggle = null;
    if (assignable && meId && all.length) {
      const id = 'inv-default-mine';
      const box = h('input', { type: 'checkbox', id, prop: { checked: readListDefault(store) === 'me' } });
      const said = h('span', { class: 'visually-hidden', role: 'status' });
      box.addEventListener('change', () => {
        const ok = writeListDefault(store, box.checked ? 'me' : 'anyone');
        said.textContent = ok ? `This list now opens with ${box.checked ? 'your cases' : 'everyone’s cases'}.` : 'This browser does not keep the choice.';
        if (!('assignee' in ctx.route.query)) go({ assignee: box.checked ? 'me' : 'anyone' });
      });
      defaultToggle = h('label', { class: ['check', 'filterline__end'], for: id }, box, h('span', null, 'Always open with mine'), said);
    }

    // ---- The list, under its status ----
    const pane = h('section', { class: 'pane', 'aria-labelledby': 'pane-title' });
    const list = h('ol', { class: ['vrows', 'cases'], 'aria-label': 'Investigations, open ones first' });
    const rows = [];
    const split = createListPane(ctx, {
      rows: () => rows, pane, pageOf: caseHref,
      read: (r) => (isOpaqueId(r.query.open) ? r.query.open : ''), write: (id) => ({ open: id }),
      load: async (id, signal) => caseBrief(ctx, await ctx.api.investigation(id, { signal }), { signal }),
      gone: () => empty('This case is no longer here', '', null, { icon: 'investigations' }),
    });
    const caseRow = (i) => h('li', { class: ['vrow', 'case'], 'data-id': i.id }, h('a', { class: ['vrow__link', 'case__link'], href: split.target(i.id), 'data-row-link': '' },
      h('span', { class: 'vrow__main' },
        h('span', { class: 'case__title' }, i.title || '(untitled)'),
        h('span', { class: 'vrow__facts' }, [plural(eventCountOf(i), 'event'), assignable ? (i.assignee ? (i.assignee === meId ? 'yours' : i.assignee_name || i.assignee) : 'nobody has it') : '', i.priority === 'high' ? 'high priority' : ''].filter(Boolean).join(', '))),
      h('span', { class: 'vrow__side' }, 'max_severity' in i ? sevChip(i.max_severity) : null, h('span', { class: 'vrow__when', title: formatDateTime(i.updated_at) }, formatRelative(i.updated_at)))));
    for (const status of INVESTIGATION_STATUSES) {
      const some = cases.filter((i) => i.status === status);
      if (!some.length) continue;
      if (!filters.status) list.appendChild(h('li', { class: 'cases__head' }, STATUS_WORDS[status].label, h('span', null, formatCount(some.length))));
      for (const i of some) { const li = caseRow(i); rows.push(li); list.appendChild(li); }
    }

    const filtered = Boolean(filters.status) || filters.assignee !== 'anyone';
    mount(root,
      pageHead({
        title: casesAnswer(all, assignable ? meId : ''),
        lead: filtered && all.length ? `${formatCount(cases.length)} of ${formatCount(all.length)} shown.` : null,
        actions: [create],
        about: [
          ['What a case is', 'Evidence, notes and who is working on it, collected by the people here. AegisMesh never opens or closes one by itself. Every change is audited.'],
          ['What is new', 'Events a case’s sources sent after the newest one attached to it. They are not part of the case until someone attaches them.'],
          canWrite ? null : ['Changing cases', 'Opening or changing one needs the permission to change investigations, which your role does not include.'],
        ],
      }),
      all.length ? h('div', { class: 'filterline' },
        segmented({ label: 'Status', options: [['', 'All'], ...INVESTIGATION_STATUSES.map((s) => [s, STATUS_WORDS[s].label])], value: filters.status, onChange: (s) => go({ status: s }) }),
        assignable ? segmented({ label: 'Assignee', options: Object.entries(ASSIGNEE_WORDS), value: filters.assignee, onChange: (a) => go({ assignee: a }) }) : null,
        defaultToggle) : null,
      cases.length
        ? h('div', { class: 'listdetail' }, h('div', { class: 'listdetail__list' }, list), pane)
        : h('div', { class: 'area' }, filtered
          ? empty('No case matches', '', h('a', { class: ['btn', 'btn--primary'], href: href('investigations', { assignee: 'anyone' }) }, 'Show every case'))
          : empty('Nothing is being looked into', canWrite ? 'Start a case from a visit, a campaign or an event, and its evidence comes with it.' : '', canWrite ? h('a', { class: 'btn', href: href('sessions') }, 'See the sessions') : null, { art: true })));
    return { cleanup: () => split.cleanup(), update: split.sync, mounted: () => split.sync(ctx.route) };
  },
};
