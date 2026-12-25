// Cases (the API calls them investigations): what is on my plate. Open cases first, the chosen one in
// short beside the list: what is known, what its sources sent since, and the
// last note. The list is unpaged, so the filters apply in the browser (an
// older server knows neither the assignee filter nor the field, and then the
// assignee parts are left out). Archived cases are a list of their own: they
// are read-only, and nothing in them is waiting.

import { h, mount } from '../lib/dom.js';
import { href, isOpaqueId, withQuery } from '../lib/route.js';
import { INVESTIGATION_STATUSES } from '../lib/taxonomy.js';
import { formatCount, formatRelative, formatDateTime } from '../lib/format.js';
import { plural } from '../lib/insight.js';
import { normalizeInvestigationFilters, filterInvestigations, readListDefault, writeListDefault, caseTally, orderCases, casesAnswer, STATUS_WORDS, isArchived } from '../lib/workspace.js';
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
  title: 'Cases',
  async render(root, ctx) {
    const store = storage();
    const f = normalizeInvestigationFilters(ctx.route.query, readListDefault(store));
    const archive = ctx.route.query.archived === '1' && Boolean(ctx.api.archivedInvestigations);
    const res = archive ? await ctx.api.archivedInvestigations({ signal: ctx.signal }) : await ctx.api.investigations('', { signal: ctx.signal });
    const listed = Array.isArray(res.investigations) ? res.investigations : [];
    // An older server ignores the question and sends the cases in use: only
    // what says it is archived is shown as such.
    const all = archive ? listed.filter(isArchived) : listed;
    const noArchive = archive && listed.length > 0 && !listed.some((i) => 'archived_at' in i);
    // Round 8 fields: present on every item from a newer server.
    const assignable = all.some((i) => 'assignee' in i) || (!all.length && Boolean(ctx.me));
    const meId = ctx.me?.id || '';
    const filters = archive ? { status: '', assignee: 'anyone' } : assignable ? f : { ...f, assignee: 'anyone' };
    // A server that predates the archive sends no `archived_at`.
    const canArchive = archive || !all.length || all.some((i) => 'archived_at' in i);
    const cases = orderCases(filterInvestigations(all, filters, meId)).filter((i) => isOpaqueId(i.id));
    const go = (patch) => ctx.navigate(withQuery(ctx.route, { open: '', ...patch }));
    const canWrite = ctx.can('investigations.write');

    let create = null;
    if (canWrite && !archive) {
      create = h('button', { class: ['btn', 'btn--primary'], type: 'button' }, 'New case');
      create.addEventListener('click', async () => {
        const inv = await newInvestigationDialog(ctx);
        if (inv?.id && isOpaqueId(inv.id)) {
          toast('ok', 'Case opened.');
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
    const list = h('ol', { class: ['vrows', 'cases'], 'aria-label': archive ? 'Archived cases, latest change first' : 'Cases, open ones first' });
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
        h('span', { class: 'vrow__facts' }, [caseTally(i, { rest: !(Number(i.gone_events) > 0) }), assignable ? (i.assignee ? (i.assignee === meId ? 'yours' : i.assignee_name || i.assignee) : 'nobody has it') : '', i.priority === 'high' ? 'high priority' : '', Number(i.gone_events) > 0 ? `${i.gone_events} gone` : '', Number(i.indexed_only_events) > 0 ? `${i.indexed_only_events} not kept` : ''].filter(Boolean).join(', '))),
      h('span', { class: 'vrow__side' }, 'max_severity' in i ? sevChip(i.max_severity) : null, h('span', { class: 'vrow__when', title: formatDateTime(i.updated_at) }, formatRelative(i.updated_at)))));
    for (const status of INVESTIGATION_STATUSES) {
      const some = cases.filter((i) => i.status === status);
      if (!some.length) continue;
      if (!filters.status && !archive) list.appendChild(h('li', { class: 'cases__head' }, STATUS_WORDS[status].label, h('span', null, formatCount(some.length))));
      for (const i of some) { const li = caseRow(i); rows.push(li); list.appendChild(li); }
    }

    const filtered = Boolean(filters.status) || filters.assignee !== 'anyone';
    mount(root,
      pageHead({
        title: archive ? (all.length ? plural(all.length, 'archived case') : 'No archived cases') : casesAnswer(all, assignable ? meId : ''),
        lead: archive ? all.length && 'Read-only. Open one to restore it, or to delete it for good.' : filtered && all.length ? `${formatCount(cases.length)} of ${formatCount(all.length)} shown.` : null,
        actions: [create],
        about: [
          ['What a case is', 'Evidence, notes and who is working on it, collected by the people here. AegisMesh never opens or closes one by itself. Every change is audited.'],
          ['What is new', 'Events a case’s sources sent after the newest one attached to it. They are not part of the case until someone attaches them.'],
          canWrite ? null : ['Changing cases', 'Opening or changing one needs a permission your role does not include.'],
        ],
      }),
      archive ? h('p', null, h('a', { href: href('investigations') }, 'Back to the cases in use')) : all.length || canArchive ? h('div', { class: 'filterline' },
        !all.length ? null : segmented({ label: 'Status', options: [['', 'All'], ...INVESTIGATION_STATUSES.map((s) => [s, STATUS_WORDS[s].label])], value: filters.status, onChange: (s) => go({ status: s }) }),
        assignable && all.length ? segmented({ label: 'Assignee', options: Object.entries(ASSIGNEE_WORDS), value: filters.assignee, onChange: (a) => go({ assignee: a }) }) : null,
        defaultToggle,
        canArchive ? h('a', { class: ['btn', 'btn--quiet', defaultToggle ? '' : 'filterline__end'], href: href('investigations', { archived: '1' }) }, 'Archived cases') : null) : null,
      cases.length
        ? h('div', { class: 'listdetail' }, h('div', { class: 'listdetail__list' }, list), pane)
        : h('div', { class: 'area' }, archive ? empty(noArchive ? 'This server keeps no archive' : 'Nothing has been archived', noArchive ? 'It is older than the console. Update it to archive cases.' : 'Archive a case when it is finished: it leaves the list, and its evidence and notes stay.', null, { icon: 'inbox' }) : filtered
          ? empty('No case matches', '', h('a', { class: ['btn', 'btn--primary'], href: href('investigations', { assignee: 'anyone' }) }, 'Show every case'))
          : empty('Nothing is being looked into', canWrite ? 'Start a case from a visit, a campaign or an event, and its evidence comes with it.' : '', canWrite ? h('a', { class: 'btn', href: href('sessions') }, 'See the sessions') : null, { art: true })));
    return { cleanup: () => split.cleanup(), update: split.sync, mounted: () => split.sync(ctx.route) };
  },
};
