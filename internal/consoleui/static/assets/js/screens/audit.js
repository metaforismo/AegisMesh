// Audit trail: who did what, newest first.
//
// The trail is a hash chain, so it is drawn as one: every record is a link
// on the rail beside it. Verify asks the server to recompute the whole file
// and the links then show its single answer: consistent, or consistent up to
// the first record that is not. It never claims more than the server said.

import { h, mount } from '../lib/dom.js';
import { href, normalizeAuditFilters } from '../lib/route.js';
import { AUDIT_ACTIONS } from '../lib/taxonomy.js';
import { plural } from '../lib/insight.js';
import { onDay } from '../lib/memory.js';
import { STATUS_WORDS } from '../lib/workspace.js';
import { tenantInfo } from '../lib/tenant.js';
import { formatCount, formatRelative, formatClock, shortId, dayKey, dayLabel } from '../lib/format.js';
import { pageHead, badge, seal, empty, pager, banner, labelFor, copyable, evidence, timeEl, kv, filterChip } from '../ui/components.js';
import { icon } from '../ui/icons.js';
import { parseAuditDetail, formatSettingRaw, settingLabel, isSettingKey, isAccountId } from '../lib/settings.js';
import { permissionLabel, isRoleId, roleNameOf } from '../lib/perms.js';

// Actions grouped for the filter, each with words beside its code.
export const ACTION_GROUPS = [
  ['Sign-in and sessions', { 'session.login': 'Signed in', 'session.login_failed': 'Sign-in failed', 'session.logout': 'Signed out', 'session.oidc_login': 'Signed in with single sign-on', 'session.oidc_denied': 'Single sign-on refused', 'session.tenant_switch': 'Switched tenant', 'session.revoke': 'Revoked a session' }],
  ['Access', { 'account.create': 'Created an account', 'account.update': 'Changed an account', 'key.create': 'Created an API key', 'key.revoke': 'Revoked an API key', 'role.create': 'Created a role', 'role.update': 'Changed a role', 'role.delete': 'Deleted a role', 'authz.denied': 'Refused: not permitted' }],
  ['Settings and posture', { 'settings.update': 'Changed a setting', 'settings.revert': 'Reverted a setting', 'posture.accept': 'Accepted a posture risk', 'posture.unaccept': 'Revoked a risk acceptance', 'preferences.update': 'Changed own preferences', 'notification.preferences': 'Changed inbox settings', 'notification.read': 'Marked notices as read' }],
  ['Cases', { 'investigation.create': 'Opened a case', 'investigation.update': 'Changed a case', 'investigation.assign': 'Assigned a case', 'investigation.note': 'Added a note', 'investigation.attach': 'Attached evidence', 'investigation.detach': 'Detached evidence', 'investigation.archive': 'Archived a case', 'investigation.restore': 'Restored a case', 'investigation.delete': 'Deleted a case' }],
  ['Evidence out', { 'event.read': 'Read an event', 'export.indicators': 'Downloaded addresses', 'export.events': 'Downloaded event files', 'session.report': 'Downloaded a visit report', 'investigation.report': 'Downloaded a case report' }],
  ['Audit', { 'audit.read': 'Read the audit trail', 'audit.verify': 'Verified the chain', 'audit.export': 'Exported the audit trail' }],
  ['Fleet', { 'fleet.token.create': 'Created an enrollment token', 'fleet.token.delete': 'Deleted an enrollment token', 'fleet.node.enroll': 'Enrolled a node', 'fleet.node.revoke': 'Revoked a node', 'fleet.node.rejected': 'Refused a node' }],
];
const ACTION_WORDS = Object.assign({}, ...ACTION_GROUPS.map(([, m]) => m));

const LOGIN_REASONS = Object.freeze({
  unknown_token: 'What was entered is no key or token this console knows.',
  key_revoked: 'The key had been revoked.',
  key_expired: 'The key had expired.',
  account_disabled: 'The account of the key is disabled.',
  no_tenant: 'The account of the key has no tenant to sign in to.',
  too_many_attempts: 'Too many attempts in a short time, so this one was not checked.',
});

// A structured detail (round 6) as words: a setting's from → to and its
// reason; a role's name and permissions; an acceptance's end and reason.
// Anything else, or a detail that does not parse, is shown as written.
export function structuredDetail(r) {
  const d = parseAuditDetail(r.detail);
  if (!d) return null;
  if ((r.action === 'settings.update' || r.action === 'settings.revert') && ('from' in d || 'to' in d)) {
    const item = { key: isSettingKey(r.target) ? r.target : '' };
    return h('div', { class: 'audit-change' },
      h('p', { class: 'change' },
        item.key ? h('span', { class: 'change__key' }, `${settingLabel(item.key)}: `) : null,
        h('span', { class: 'change__from' }, formatSettingRaw(item, d.from ?? '')),
        h('span', { class: 'change__arrow', 'aria-hidden': 'true' }, ' → '),
        h('span', { class: 'visually-hidden' }, ' to '),
        h('span', { class: 'change__to' }, formatSettingRaw(item, d.to ?? ''))),
      d.reason ? h('p', { class: 'change__reason' }, h('span', { class: 'caps' }, 'Reason'), ' ', d.reason) : null,
      item.key ? h('a', { class: 'audit-change__link', href: href('settings', 'history', { key: item.key }) }, 'Change history') : null);
  }
  if ((r.action === 'investigation.delete' || r.action === 'investigation.create') && 'events' in d) {
    // The title and the addresses are never here: the trail cannot be erased.
    const from = /^(session|campaign):([A-Za-z0-9_-]{8,64})$/.exec(d.origin || '');
    const origin = from ? [' from ', h('a', { href: from[1] === 'campaign' ? href('campaigns', from[2]) : href('sessions', from[2]) }, from[1] === 'campaign' ? 'this campaign' : 'this visit')] : null;
    // Older records of the trail hold one number for events and signals.
    const [all, wrote] = [Number(d.events) || 0, Number(d.signals) || 0];
    const n = wrote ? [all > wrote ? plural(all - wrote, 'event') : '', plural(wrote, 'signal')].filter(Boolean).join(' and ') : `${plural(all, 'event')}${all && !('signals' in d) ? ', signals included,' : ''}`;
    if (r.action === 'investigation.create') return h('div', { class: 'audit-change' }, h('p', null, `With ${n.replace(/,$/, origin ? ',' : '')}`, origin, '.'));
    const day = (v) => (Number.isFinite(Date.parse(v)) ? onDay(v) : '');
    const [a, b] = [day(d.first_event), day(d.last_event)];
    const when = !a || !b ? '' : a === b ? `, all ${a},` : `, the first ${a}, the last ${b},`;
    return h('div', { class: 'audit-change' },
      h('p', null, `It held ${when ? n.replace(/,$/, '') : n}${when} and ${plural(Number(d.notes) || 0, 'note')}.${d.severity ? ` Highest severity ${d.severity}.` : ''}${d.priority ? ` Priority ${d.priority}.` : ''}`),
      h('p', null, `Opened ${day(d.created)}`.trim(), origin, '.'));
  }
  if (r.action === 'investigation.update' && 'fields' in d) {
    const word = (v) => STATUS_WORDS[v]?.label.toLowerCase() || v;
    const fields = String(d.fields).split(',');
    const said = [
      d.status ? `Now ${word(d.status)}${d.status_was ? `, was ${word(d.status_was)}` : ''}.` : '',
      d.priority ? `Priority ${d.priority}${d.priority_was ? `, was ${d.priority_was}` : ''}.` : '',
      fields.includes('title') ? 'Its title was changed; the trail does not keep titles.' : '',
      fields.includes('none') ? 'Nothing changed.' : '',
    ].filter(Boolean);
    if (said.length) return h('div', { class: 'audit-change' }, h('p', null, said.join(' ')));
  }
  // The record names what was changed in an account, not to what.
  if (r.action === 'account.update' && /^[a-z,]{1,60}$/.test(d.fields || '')) {
    return h('div', { class: 'audit-change' }, h('p', null, `Changed: ${d.fields.split(',').join(', ')}. The trail does not say to what.`));
  }
  if (r.action === 'session.login_failed' && LOGIN_REASONS[d.reason]) {
    return h('div', { class: 'audit-change' }, h('p', null, LOGIN_REASONS[d.reason], isAccountId(d.account) ? [' It belongs to ', h('a', { href: href('settings', 'accounts', d.account) }, 'this account'), '.'] : null));
  }
  if (r.action?.startsWith('role.') && ('name' in d || 'permissions' in d)) {
    const perms = typeof d.permissions === 'string' && d.permissions ? d.permissions.split(',') : [];
    return h('div', { class: 'audit-change' },
      d.name ? h('p', null, h('span', { class: 'caps' }, 'Role'), ' ', isRoleId(r.target) && r.action !== 'role.delete' ? h('a', { href: href('settings', 'roles', r.target) }, d.name) : d.name) : null,
      perms.length ? h('p', { class: 'muted', title: perms.join(', ') }, `${perms.length} permission${perms.length === 1 ? '' : 's'}: `, perms.slice(0, 4).map((p) => permissionLabel(p).toLowerCase()).join('; '), perms.length > 4 ? `; and ${perms.length - 4} more` : '') : null);
  }
  if (r.action?.startsWith('posture.') && ('until' in d || 'reason' in d)) {
    return h('div', { class: 'audit-change' },
      d.until ? h('p', null, h('span', { class: 'caps' }, 'Until'), ' ', timeEl(d.until)) : null,
      d.reason ? h('p', { class: 'change__reason' }, h('span', { class: 'caps' }, 'Reason'), ' ', d.reason) : null);
  }
  return null;
}

const PAGE = 100;
const OUTCOME = { ok: 'ok', denied: 'warn', error: 'danger' };
const STATE_WORD = { ok: 'Consistent', broken: 'First inconsistent record', beyond: 'After the break, not trusted' };

// "ada changed a setting": the actor and the action in words; an action the
// console does not know is shown by its code.
const lower = (t) => t.charAt(0).toLowerCase() + t.slice(1);
// The server's own words come first: they also say when it was only tried.
const wordsOf = (r) => (typeof r.label === 'string' && r.label ? lower(r.label.slice(0, 160)) : ACTION_WORDS[r.action] ? lower(ACTION_WORDS[r.action]) : '');

// OIDC records carry the provider's stable identity: issuer and subject.
// Both are claims from an external identity provider, so they are shown as
// evidence (mono label, text only), never as interface text.
function recordRow(r) {
  const issuer = typeof r.issuer === 'string' ? r.issuer : '';
  const subject = typeof r.subject === 'string' ? r.subject : '';
  const structured = structuredDetail(r);
  const known = wordsOf(r);
  const state = h('p', { class: 'arow__state' });
  const el = h('li', { class: ['arow', r.outcome === 'ok' ? '' : 'is-refused', /^audit\.read$/.test(r.action) ? 'is-read' : ''] },
    h('span', { class: 'arow__link', 'aria-hidden': 'true' }),
    h('details', null,
      h('summary', { class: 'arow__sum' },
        h('time', { class: 'arow__when', datetime: r.time }, formatClock(r.time)),
        h('span', { class: 'arow__what' }, h('strong', null, r.actor || 'someone'), ' ', known || h('code', null, r.action),
          r.target && (!structured || /^investigation\.|^session\.login_failed$|^account\.update$/.test(r.action)) ? [' ', h('code', { class: 'arow__target' }, r.target)] : null),
        r.outcome && r.outcome !== 'ok' ? badge(OUTCOME[r.outcome] || 'neutral', labelFor(r.outcome)) : null),
      h('div', { class: 'arow__more' }, state, kv([
        ['Record', String(r.seq)],
        ['Time', timeEl(r.time)],
        ['Action', h('code', null, r.action)],
        r.target ? ['Target', h('code', null, r.target)] : null,
        // A custom role's id says nothing to a reader: "Custom role", id in the title.
        r.role ? ['Role', h('span', { title: isRoleId(r.role) ? r.role : null }, roleNameOf(r.role))] : null,
        ['Outcome', labelFor(r.outcome || 'unknown')],
        ['From', h('code', null, r.remote || '—')],
        structured && r.detail ? ['As written', h('code', null, r.detail)] : null,
        issuer ? ['Issuer', evidence(issuer)] : null,
        subject ? ['Subject', evidence(subject)] : null,
        ['Hash', h('span', { class: 'hash' }, copyable(r.hash, { label: 'record hash', display: shortId(r.hash, 24) }))],
      ]))),
    structured || r.detail ? h('div', { class: 'arow__detail' }, structured || r.detail) : null);
  return { seq: Number(r.seq), el, mark(st) { if (st) el.dataset.state = st; else delete el.dataset.state; state.textContent = st ? STATE_WORD[st] : ''; } };
}

// The action filter, grouped, every action with its words.
function actionSelect(value) {
  const known = new Set(ACTION_GROUPS.flatMap(([, m]) => Object.keys(m)));
  const rest = AUDIT_ACTIONS.filter((a) => !known.has(a));
  return h('select', { class: ['select', 'filterline__select'], name: 'action', 'aria-label': 'Action' },
      h('option', { value: '', selected: !value }, 'Any action'),
      ACTION_GROUPS.map(([group, m]) => h('optgroup', { label: group }, Object.entries(m).filter(([a]) => AUDIT_ACTIONS.includes(a)).map(([a, w]) => h('option', { value: a, selected: a === value }, w)))),
      rest.length ? h('optgroup', { label: 'Other' }, rest.map((a) => h('option', { value: a, selected: a === value }, a))) : null);
}

export default {
  title: 'Audit trail',
  async render(root, ctx) {
    const filters = normalizeAuditFilters(ctx.route.query);
    const filtered = Object.keys(filters).length > 0;
    const tenants = tenantInfo(ctx.session);
    const res = await ctx.api.audit(filters, '', PAGE, { signal: ctx.signal });
    const records = Array.isArray(res.records) ? res.records : [];
    let cursor = res.next_cursor || '';
    let verdict = null;
    let day = '';
    let list = null;
    const rows = [];
    const days = h('div', { class: 'alog' });
    // A day's records share a heading; "Load more" continues the last day.
    const add = (more) => {
      for (const r of more) {
        const key = dayKey(r.time);
        if (key !== day || !list) {
          day = key;
          list = h('ol', { class: 'alog__day' });
          days.append(h('h2', { class: 'alog__date' }, dayLabel(r.time)), list);
        }
        const row = recordRow(r);
        if (verdict) row.mark(stateOf(row.seq));
        rows.push(row);
        list.append(row.el);
      }
    };
    // A record's state from the server's one answer.
    const stateOf = (seq) => {
      const bad = Number(verdict.first_invalid_seq) || 0;
      return verdict.verified || (bad > 0 && seq < bad) ? 'ok' : seq === bad ? 'broken' : 'beyond';
    };
    add(records);

    const pagerSlot = h('div');
    // "Load more" appends its page; the records already drawn stay.
    const paintPager = () => {
      mount(pagerSlot, pager({
        shown: rows.length, hasMore: Boolean(cursor),
        capText: ctx.can('audit.export') ? 'The list stops here. Filter by action or actor, or export the whole trail from Settings.' : 'The list stops here. Filter by action or actor to reach older records.',
        onMore: async () => {
          const next = await ctx.api.audit(filters, cursor, PAGE, { signal: ctx.signal });
          add(next.records || []);
          cursor = next.next_cursor || '';
          paintPager();
        },
      }));
    };
    if (rows.length) paintPager();

    const resultSlot = h('div', { class: 'averify', role: 'status' });
    const verifyBtn = h('button', { class: 'btn', type: 'button' }, icon('shield', { size: 'sm' }), 'Verify chain');
    verifyBtn.addEventListener('click', async () => {
      verifyBtn.disabled = true;
      verdict = null;
      for (const r of rows) r.mark('');
      mount(resultSlot, h('p', { class: 'btn-row muted' }, h('span', { class: 'spinner', 'aria-hidden': 'true' }), 'Recomputing the whole chain…'));
      try {
        verdict = await ctx.api.verifyAudit({ signal: ctx.signal });
        for (const r of rows) r.mark(stateOf(r.seq));
        const bad = Number(verdict.first_invalid_seq) || 0;
        const seqs = rows.map((r) => r.seq).filter(Number.isFinite);
        let where = null;
        if (!verdict.verified && seqs.length) {
          if (bad && bad < Math.min(...seqs)) where = `Record ${bad} is older than the ones listed, so every one of them comes after the break.`;
          else if (bad > Math.max(...seqs)) where = `Record ${bad} is newer than the ones listed; these are consistent.`;
        }
        mount(resultSlot,
          seal(verdict.verified === true, verdict.verified ? `Chain consistent across ${formatCount(verdict.records)} records` : `Chain broken at record ${bad || '?'}`),
          h('span', { class: 'note' }, verdict.verified ? 'That is not proof of who wrote it.' : verdict.error || 'The server gave no detail.'),
          where ? h('span', { class: 'note' }, where) : null);
        rows.find((r) => r.seq === bad)?.el.scrollIntoView?.({ block: 'center' });
      } catch (err) {
        mount(resultSlot, banner('danger', 'Verification failed to run', err?.message || ''));
      } finally {
        verifyBtn.disabled = false;
      }
    });

    const action = actionSelect(filters.action || '');
    const actor = h('input', { class: 'input', name: 'actor', type: 'search', placeholder: 'Actor, exact', 'aria-label': 'Actor', maxlength: 64, autocomplete: 'off', spellcheck: 'false', 'data-search': '', prop: { value: filters.actor || '' } });
    const form = h('form', { class: 'filterline' }, action, h('div', { class: 'input-icon' }, icon('search', { size: 'sm' }), actor), h('button', { class: 'btn', type: 'submit' }, 'Filter'),
      filters.action ? filterChip({ name: 'Action', text: ACTION_WORDS[filters.action] || filters.action, removeHref: href('audit', { actor: filters.actor || '' }) }) : null,
      filters.actor ? filterChip({ name: 'Actor', text: filters.actor, removeHref: href('audit', { action: filters.action || '' }) }) : null);
    const apply = () => ctx.navigate(href('audit', normalizeAuditFilters({ action: action.value, actor: actor.value.trim() })));
    form.addEventListener('submit', (e) => { e.preventDefault(); apply(); });
    action.addEventListener('change', apply);

    // Opening this page writes an `audit.read` record, so the newest record
    // is usually the reader: the answer is the last one that is not a read.
    const last = records.find((r) => r.action !== 'audit.read' && wordsOf(r));
    mount(root,
      pageHead({
        title: filtered ? (rows.length ? `${formatCount(rows.length)}${cursor ? ' or more' : ''} ${rows.length === 1 ? 'record matches' : 'records match'}` : 'No record matches')
          : last ? `Last: ${last.actor || 'someone'} ${wordsOf(last)}, ${formatRelative(last.time)}` : rows.length ? 'Only this trail has been read' : 'Nothing recorded yet',
        lead: tenants.show ? `The trail of tenant ${tenants.active}.` : null,
        actions: rows.length ? [verifyBtn, ctx.can('audit.export') ? h('a', { class: 'btn', href: '#/settings/audit-export' }, icon('download', { size: 'sm' }), 'Export') : null] : null,
        about: [
          ['What is recorded', 'Sign-ins, tenant switches, changes to accounts, roles, settings and cases, evidence taken out, and fleet administration. Reading this page is recorded too.'],
          ['The chain', 'Records are only ever appended, and each carries the hash of the one before it. Verifying recomputes the whole file. It shows the file is consistent with itself, not who wrote it: someone who can write to it can rewrite the whole chain.'],
          tenants.show ? ['Tenants', 'Each keeps its own chain.'] : null,
        ].filter(Boolean),
      }),
      form, resultSlot,
      rows.length ? h('div', { class: ['area', 'alog-area'] }, days, pagerSlot)
        : h('div', { class: 'area' }, empty(filtered ? 'Nothing matches these filters' : 'No audit records', '', filtered ? h('a', { class: 'btn', href: '#/audit' }, 'Clear the filters') : null)));
  },
};
