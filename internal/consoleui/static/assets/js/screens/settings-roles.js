// Settings, administration: roles and permissions (contract r6). The list
// of built-in and custom roles with who holds them and a risk summary; a
// role's page with its permission matrix, a live "can and cannot" summary
// and, for custom roles, the editor with a diff before saving.
//
// Built-in roles are read-only (the server refuses changes); "Duplicate as
// custom role" starts the editor from their permissions. The server checks
// every request; a 403 or an older server's 404 is answered in place.

import { h, mount } from '../lib/dom.js';
import { ApiError, describeError } from '../lib/api.js';
import { isMissingEndpoint, plural } from '../lib/insight.js';
import { href } from '../lib/route.js';
import { formatCount } from '../lib/format.js';
import {
  normalizeCatalogue, groupCatalogue, CATALOGUE, BUILTIN_PERMS, BUILTIN_ROLES, riskMeta, isRoleId,
  validateRoleName, validateRoleDescription, validateRolePermissions, permissionDiff, diffSentence,
  assignedTotal, roleSummary, permCountLine, rolesRisk, permissionLabel, ROLE_NAME_MAX, ROLE_DESCRIPTION_MAX,
  missingDependencies, roleDisplayName,
} from '../lib/perms.js';
import { roleText, sourceMeta, isAccountId, accountStatusMeta, refusalMessage } from '../lib/settings.js';
import { panel, table, badge, timeEl, banner, empty, toast, failureState, kv } from '../ui/components.js';
import { confirmAction, formField, errorSummary, olderServerState, notPermittedState } from '../ui/settings-kit.js';
import { icon } from '../ui/icons.js';

const OLDER = () => ({
  title: 'This server does not provide custom roles yet',
  detail: 'The console is newer than the AegisMesh server answering it. Until the server is updated, accounts use the three built-in roles below, whose permissions are fixed.',
  actions: [h('a', { class: 'btn', href: '#/settings/accounts' }, 'Go to accounts')],
});

// Why a high-risk permission is high risk, in one sentence each.
export const HIGH_RISK_WHY = Object.freeze({
  'accounts.manage': 'Can create managed accounts and give them any role, including this one.',
  'roles.manage': 'Can change what every custom role allows, including its own.',
  'sessions.manage': 'Can sign out anyone, every admin included.',
  'settings.manage': 'Can change session and key lifetimes and the sign-in banner for everyone, and accept posture risk.',
  'investigations.delete': 'Can destroy archived cases with the evidence and notes kept in them. Nobody can bring them back.',
  'fleet.manage': 'Can enroll nodes whose evidence is then trusted here, and revoke nodes.',
});

async function attempt(fn) {
  try {
    return { value: await fn() };
  } catch (err) {
    if (err?.name === 'AbortError') throw err;
    if (err instanceof ApiError && err.status === 401) throw err;
    return { error: err };
  }
}

// The roles the server knows, or the built-ins when it predates roles.
export async function loadRoles(ctx) {
  const r = await attempt(() => ctx.api.roles({ signal: ctx.signal }));
  if (r.value) return { items: Array.isArray(r.value.items) ? r.value.items.filter((x) => x && isRoleId(x.id)) : [], limits: r.value.limits || {}, older: false };
  if (isMissingEndpoint(r.error)) return { items: builtinRoles(), limits: {}, older: true };
  return { error: r.error };
}

export function builtinRoles() {
  return BUILTIN_ROLES.map((id) => ({ id, name: roleText(id).label, description: roleText(id).summary, builtin: true, permissions: [...BUILTIN_PERMS[id]], assigned: null }));
}

async function loadCatalogue(ctx) {
  const r = await attempt(() => ctx.api.permissions({ signal: ctx.signal }));
  return normalizeCatalogue(r.value);
}

// A risk mark: shape and word. High risk is a filled triangle with "!",
// elevated a half-filled square, low a hollow dot.
export function riskMark(risk, { compact = false } = {}) {
  const m = riskMeta(risk);
  return h('span', { class: ['risk', `risk--${m.key}`, compact ? 'risk--compact' : ''], title: m.text },
    h('span', { class: 'risk__mark', 'aria-hidden': 'true' }),
    h('span', { class: compact ? 'visually-hidden' : 'risk__word' }, m.label));
}

const kindBadge = (r) => (r.builtin ? badge('neutral', 'Built in') : badge('info', 'Custom'));

function holdersText(assigned, { inline = false } = {}) {
  if (!assigned) return h('span', { class: 'muted' }, 'not reported');
  const parts = [['managed', 'managed'], ['config', 'configured'], ['oidc', 'single sign-on']]
    .filter(([k]) => assigned[k] > 0).map(([k, w]) => `${formatCount(assigned[k])} ${w}`);
  if (!parts.length) return h('span', { class: 'muted' }, 'nobody');
  return inline ? parts.join(' · ') : h('span', { class: 'holders' }, parts.map((p) => h('span', null, p)));
}

// ---- The list ---------------------------------------------------------------------

export async function rolesPage(v) {
  const { ctx } = v;
  const [loaded, catalogue] = await Promise.all([loadRoles(ctx), loadCatalogue(ctx)]);
  if (loaded.error) {
    if (loaded.error instanceof ApiError && loaded.error.status === 403) return notPermittedState(v.roleName, 'roles', 'accounts.read');
    return panel({ body: failureState({ ...describeError(loaded.error), retry: true, actions: [] }, () => ctx.rerender()) });
  }
  const { items, limits, older } = loaded;
  const canManage = ctx.can('roles.manage') && !older;
  const risk = rolesRisk(items);
  const create = canManage ? h('a', { class: ['btn', 'btn--primary'], href: href('settings', 'roles', 'new') }, icon('plus', { size: 'sm' }), 'Create role') : null;
  const custom = risk.custom;
  v.title = `${plural(items.length, 'role')}, ${custom} custom`;
  v.lead = [risk.high ? `${plural(risk.high, 'custom role')} can grant access or change the console. ` : '', custom && risk.unused ? `${risk.unused} ${risk.unused === 1 ? 'is' : 'are'} held by nobody.` : ''].filter(Boolean);
  v.about = [
    ['Built-in roles', 'Fixed, so that configured operators and single sign-on mappings always mean the same thing. To adjust one, duplicate it.'],
    ['Custom roles', `For managed accounts.${limits.max_roles ? ` At most ${formatCount(limits.max_roles)}.` : ''}`],
    ...['high', 'elevated', 'low'].map((k) => [riskMeta(k).label, riskMeta(k).text]),
    !older && !canManage ? ['Changing roles', `Creating or changing them needs “${permissionLabel('roles.manage', catalogue)}”, which your role does not include.`] : null,
  ].filter(Boolean);
  const highOf = (r) => (r.permissions || []).filter((p) => catalogue.find((c) => c.id === p)?.risk === 'high').length;

  const list = table({
    caption: 'Roles',
    columns: [
      { label: 'Role', className: 'col-summary', lead: true, cell: (r) => h('span', { class: 'stack-tight' },
        older ? h('strong', null, roleDisplayName(r)) : h('a', { class: 'role-name', href: href('settings', 'roles', r.id) }, roleDisplayName(r)),
        r.description || r.builtin ? h('span', { class: ['muted', 'role-desc'] }, r.builtin ? roleText(r.id).summary : String(r.description)) : null), sort: (r) => roleDisplayName(r).toLowerCase() },
      { label: 'Kind', cell: kindBadge, sort: (r) => (r.builtin ? 0 : 1) },
      { label: 'Permissions', cell: (r) => h('span', { class: 'role-perms' },
        h('span', null, permCountLine(r.permissions, catalogue)),
        highOf(r) ? riskMark('high', { compact: true }) : null), sort: (r) => (r.permissions || []).length, sortFirst: 'desc' },
      { label: 'Held by', cell: (r) => holdersText(r.assigned), sort: (r) => assignedTotal(r.assigned), sortFirst: 'desc' },
      { label: 'Updated', cell: (r) => (r.updated_at ? timeEl(r.updated_at, { relative: true }) : h('span', { class: 'muted' }, r.builtin ? 'fixed' : '—')), sort: (r) => Date.parse(r.updated_at) || null, sortFirst: 'desc' },
    ],
    rows: items,
  });

  return h('div', { class: 'stack-lg' },
    older ? olderServerState(OLDER()) : null,
    panel({ title: 'Roles', flush: true, actions: create, body: list }));
}

// ---- The matrix -------------------------------------------------------------------

// Read mode: every permission with a granted mark or a dash, its label, id
// and risk. Edit mode: the same rows as check boxes.
function matrix(catalogue, { granted, editable, onChange }) {
  const inputs = new Map();
  const groups = groupCatalogue(catalogue).map((g) => {
    const legendId = `perm-g-${g.group.toLowerCase().replace(/\W+/g, '-')}`;
    const count = h('span', { class: ['perm-group__count', 'muted'] });
    const paintCount = () => { count.textContent = `${g.items.filter((p) => granted.has(p.id)).length} of ${g.items.length}`; };
    const rows = g.items.map((p) => {
      const why = p.risk === 'high' ? (HIGH_RISK_WHY[p.id] || riskMeta('high').text) : '';
      const body = h('span', { class: 'perm__body' },
        h('span', { class: 'perm__label' }, p.label),
        h('span', { class: 'perm__meta' }, h('code', { class: 'perm__id' }, p.id), riskMark(p.risk)),
        why ? h('span', { class: 'perm__why' }, why) : null);
      if (editable) {
        const input = h('input', { type: 'checkbox', name: 'permission', value: p.id, prop: { checked: granted.has(p.id) } });
        input.addEventListener('change', () => { if (input.checked) granted.add(p.id); else granted.delete(p.id); paintCount(); onChange?.(); });
        inputs.set(p.id, input);
        return h('li', { class: ['perm', `perm--${p.risk}`] }, h('label', { class: 'perm__row' }, input, body));
      }
      const on = granted.has(p.id);
      return h('li', { class: ['perm', `perm--${p.risk}`, on ? 'perm--on' : 'perm--off'] },
        h('span', { class: 'perm__row' },
          h('span', { class: 'perm__state', 'aria-hidden': 'true' }, on ? icon('check', { size: 'sm' }) : '–'),
          h('span', { class: 'visually-hidden' }, on ? 'Granted: ' : 'Not granted: '),
          body));
    });
    paintCount();
    const content = [h('legend', { class: 'perm-group__title', id: legendId }, g.group, ' ', count), h('ul', { class: 'perm-list' }, rows)];
    return editable ? h('fieldset', { class: 'perm-group' }, content) : h('section', { class: 'perm-group', 'aria-labelledby': legendId }, h('h3', { class: 'perm-group__title', id: legendId }, g.group, ' ', count), h('ul', { class: 'perm-list' }, rows));
  });
  return { el: h('div', { class: 'perm-matrix' }, groups), set: (id, on) => { const i = inputs.get(id); if (i) { i.checked = on; i.dispatchEvent(new Event('change')); } } };
}

// What saving would do, or what the role allows today: redrawn at every
// choice, because the consequence is the point and the boxes are the means.
// `holders`: the accounts that hold the role, when they are known.
function summaryPanel(catalogue, holders = []) {
  const body = h('div', { class: 'consequence__in' });
  const el = h('section', { class: ['area', 'consequence'], 'aria-live': 'polite', 'aria-label': 'What this role does' }, body);
  const low = (t) => t.charAt(0).toLowerCase() + t.slice(1);
  const line = (sign, p) => h('li', { class: `consequence__${sign === '+' ? 'gain' : 'lose'}` },
    h('span', { class: 'consequence__sign', 'aria-hidden': 'true' }, sign), h('span', null, low(p.label),
      p.risk === 'high' ? h('span', { class: 'consequence__why' }, riskMark('high'), ' ', HIGH_RISK_WHY[p.id] || '') : null));
  const who = (n) => {
    const names = holders.slice(0, 3).map((a) => String(a.name || a.id));
    if (!n) return 'Whoever is given this role';
    return names.length ? `${names.join(', ')}${n > names.length ? ` and ${n - names.length} more` : ''}` : plural(n, 'account');
  };
  return {
    el,
    paint(perms, { saved, affected }) {
      const s = roleSummary(perms, catalogue);
      const diff = saved ? permissionDiff(saved, perms, catalogue) : null;
      const changed = Boolean(diff && (diff.added.length || diff.removed.length));
      const get = (id) => catalogue.find((p) => p.id === id) || { id, label: id, risk: 'unknown' };
      mount(body,
        changed ? h('div', { class: 'consequence__diff' },
          h('h2', null, 'If you save this'),
          h('p', { class: 'note' }, `Not saved yet. ${diffSentence(diff, affected)}`),
          h('p', { class: 'consequence__who' }, h('strong', null, who(affected))),
          diff.added.length ? [h('p', { class: 'consequence__lead' }, 'will be able to'), h('ul', null, diff.added.map((id) => line('+', get(id))))] : null,
          diff.removed.length ? [h('p', { class: 'consequence__lead' }, 'will no longer be able to'), h('ul', null, diff.removed.map((id) => line('−', get(id))))] : null) : null,
        h('div', { class: 'consequence__now' },
          h('h2', null, changed ? 'Then this role can' : 'This role can'),
          h('p', { class: 'note' }, `${permCountLine(perms, catalogue)}.`),
          s.high.length && !changed ? h('ul', null, s.high.map((p) => line('+', p))) : null,
          h('ul', { class: ['role-list', 'role-list--can'] }, (changed ? s.can : s.can.filter((p) => p.risk !== 'high')).map((p) => h('li', null, icon('check', { size: 'sm' }), h('span', null, p.label)))),
          s.can.length ? null : h('p', { class: 'muted' }, 'Nothing yet. Choose permissions.'),
          s.cannot.length ? h('details', { class: 'fold' }, h('summary', null, `And cannot (${s.cannot.length})`), h('ul', { class: ['role-list', 'role-list--cannot'] }, s.cannot.map((p) => h('li', null, icon('close', { size: 'sm' }), h('span', null, p.label))))) : null));
    },
  };
}

function diffList(diff, catalogue) {
  return h('ul', { class: 'role-diff__list' },
    diff.added.map((id) => h('li', { class: 'role-diff__add' }, h('span', { class: 'consequence__sign', 'aria-hidden': 'true' }, '+'), h('span', { class: 'visually-hidden' }, 'Adds '), permissionLabel(id, catalogue))),
    diff.removed.map((id) => h('li', { class: 'role-diff__remove' }, h('span', { class: 'consequence__sign', 'aria-hidden': 'true' }, '−'), h('span', { class: 'visually-hidden' }, 'Removes '), permissionLabel(id, catalogue))));
}

// Accounts holding a role, with links.
function holdersPanel(role, accounts) {
  const held = accounts.filter((a) => a.role === role.id);
  const counts = role.assigned;
  return panel({
    title: 'Who holds this role', flush: true,
    meta: counts ? h('span', null, holdersText(counts, { inline: true })) : plural(held.length, 'account'),
    body: held.length ? table({
      caption: `Accounts with the role ${roleDisplayName(role)}`,
      columns: [
        { label: 'Account', className: 'col-summary', cell: (a) => (isAccountId(a.id) ? h('a', { href: href('settings', 'accounts', a.id) }, String(a.name || a.id)) : String(a.name || '—')) },
        { label: 'Source', cell: (a) => sourceMeta(a.source).label },
        { label: 'Status', cell: (a) => { const m = accountStatusMeta(a.status); return badge(m.badge, m.label); } },
      ],
      rows: held,
    }) : empty('Nobody holds this role', role.builtin ? 'No account uses it right now.' : 'Assign it to a managed account from its page under Accounts.', null, { icon: 'users' }),
  });
}

// The refusal for a role still in use: who holds it, with links.
function inUseRefusal(err, role, accounts) {
  const held = accounts.filter((a) => a.role === role.id);
  if (err?.reason !== 'in_use') return '';
  return h('div', null,
    h('p', null, `${role.name} is still assigned to ${plural(held.length || assignedTotal(role.assigned), 'account')}. Move ${held.length === 1 ? 'it' : 'them'} to another role first:`),
    held.length ? h('ul', { class: 'bullets' }, held.map((a) => h('li', null, isAccountId(a.id) ? h('a', { href: href('settings', 'accounts', a.id) }, String(a.name || a.id)) : String(a.name || a.id)))) : null);
}

// ---- One role -----------------------------------------------------------------------

export async function roleEditor(v) {
  const { ctx } = v;
  const id = v.roleId;
  const creating = id === 'new';
  const fromId = creating && isRoleId(ctx.route.query?.from) ? ctx.route.query.from : '';
  const [loaded, catalogue, accts] = await Promise.all([
    loadRoles(ctx),
    loadCatalogue(ctx),
    attempt(() => ctx.api.accounts({ signal: ctx.signal })),
  ]);
  if (loaded.error) {
    if (loaded.error instanceof ApiError && loaded.error.status === 403) return notPermittedState(v.roleName, 'roles', 'accounts.read');
    return panel({ body: failureState({ ...describeError(loaded.error), retry: true, actions: [] }, () => ctx.rerender()) });
  }
  const accounts = Array.isArray(accts.value?.items) ? accts.value.items : [];
  const canManage = ctx.can('roles.manage') && !loaded.older;
  const role = creating ? null : loaded.items.find((r) => r.id === id);
  if (!creating && !role) {
    v.detailName = 'Role not found';
    return panel({ body: empty('Role not found', 'It may have been deleted, or the link is from another server.', h('a', { href: '#/settings/roles' }, 'Go to roles'), { icon: 'search' }) });
  }
  if (creating && !canManage) {
    v.detailName = 'New role';
    return loaded.older ? olderServerState(OLDER()) : notPermittedState(v.roleName, 'to create roles', 'roles.manage');
  }
  const source = creating ? (loaded.items.find((r) => r.id === fromId) || null) : role;
  const editable = canManage && (creating || !role.builtin);
  const sourceName = source ? roleDisplayName(source) : '';
  v.detailName = creating ? (source ? `Copy of ${sourceName}` : 'New role') : roleDisplayName(role);
  v.lead = creating ? (source ? `Starts from ${sourceName}, which does not change.` : 'For managed accounts.')
    : role.builtin ? 'Built-in role, fixed. Duplicate it to start a custom one from the same permissions.'
      : editable ? (role.description ? String(role.description) : 'Custom role.') : `Read-only for you: changing roles needs “${permissionLabel('roles.manage', catalogue)}”.`;
  v.about = [
    ['When a change applies', 'On the next request of every account that holds the role.'],
    ['High risk', 'These permissions can grant access or change how the console behaves for everyone. Each says why.'],
    ['Built-in roles', 'Fixed, so that configured operators and single sign-on mappings always mean the same thing.'],
  ];

  const saved = role ? [...(role.permissions || [])] : [];
  const granted = new Set(source ? source.permissions || [] : ['evidence.read']);
  const affected = role ? (assignedTotal(role.assigned) || accounts.filter((a) => a.role === role.id).length) : 0;
  const others = loaded.items.filter((r) => r.id !== id).map((r) => r.name);
  const summary = summaryPanel(catalogue, role ? accounts.filter((a) => a.role === role.id) : []);
  const coupledBox = h('div', { class: 'perm-coupled', 'aria-live': 'polite' });
  const barLine = h('p', { class: 'savebar__say', role: 'status' });
  const repaint = () => {
    summary.paint([...granted], { saved: role ? saved : null, affected });
    if (role) {
      const d = permissionDiff(saved, [...granted], catalogue);
      barLine.textContent = d.added.length || d.removed.length ? diffSentence(d, affected) : 'Nothing changed yet.';
    } else barLine.textContent = `${permCountLine([...granted], catalogue)}.`;
    const msg = validateRolePermissions([...granted]);
    const coupled = msg && granted.size;
    mount(coupledBox, coupled ? h('div', { class: ['banner', 'banner--warn'] },
      icon('warn', { size: 'sm' }),
      h('div', null,
        h('p', null, msg),
        editable ? h('button', { class: ['btn', 'btn--sm'], type: 'button', on: { click: () => { for (const p of missingDependencies([...granted])) mat.set(p, true); } } }, (() => { const n = missingDependencies([...granted]).length; return n === 1 ? 'Also allow it' : `Also allow these ${n}`; })()) : null)) : null);
  };
  const mat = matrix(catalogue, { granted, editable, onChange: repaint });

  // Read-only page: built-in, or no permission to change roles.
  if (!editable) {
    repaint();
    const dup = canManage && role.builtin ? h('a', { class: ['btn', 'btn--primary'], href: href('settings', 'roles', 'new', { from: role.id }) }, icon('copy', { size: 'sm' }), 'Duplicate as custom role') : null;
    return h('div', { class: 'stack-lg' },
      h('div', { class: 'role-layout' },
        panel({ title: 'Permissions', actions: dup, body: mat.el }),
        summary.el),
      holdersPanel(role, accounts),
      role.builtin ? null : panel({ title: 'Record', body: kv([['Role id', h('code', null, role.id)], ['Created', role.created_at ? h('span', null, timeEl(role.created_at), role.created_by ? ` by ${role.created_by}` : '') : '—'], ['Updated', role.updated_at ? timeEl(role.updated_at, { relative: true }) : '—']]) }));
  }

  // The editor.
  const errors = errorSummary();
  const nameInput = h('input', { class: 'input', type: 'text', maxlength: ROLE_NAME_MAX, autocomplete: 'off', spellcheck: 'false', prop: { value: creating ? (source ? `${sourceName} (custom)`.slice(0, ROLE_NAME_MAX) : '') : String(role.name || '') } });
  const name = formField({ label: 'Name', control: nameInput, hint: `Shown in the account role picker. 1 to ${ROLE_NAME_MAX} characters, unique.` });
  const descInput = h('textarea', { class: 'textarea', rows: 2, maxlength: ROLE_DESCRIPTION_MAX, prop: { value: creating ? (source?.description && !source.builtin ? String(source.description) : '') : String(role.description || '') } });
  const desc = formField({ label: 'Description', control: descInput, optional: true, hint: 'Who it is for, for the next person who reviews access.' });
  const permField = {
    setError: (m) => { /* the coupled banner and the summary carry it */ if (m) mat.el.setAttribute('aria-invalid', 'true'); else mat.el.removeAttribute('aria-invalid'); },
    focus: () => mat.el.querySelector('input')?.focus(),
  };
  const submit = h('button', { class: ['btn', 'btn--primary'], type: 'submit' }, creating ? 'Create role' : 'Review and save');
  const del = !creating ? h('button', { class: ['btn', 'btn--danger'], type: 'button' }, 'Delete role') : null;
  const cancel = h('a', { class: 'btn', href: creating ? '#/settings/roles' : href('settings', 'roles', role.id) }, creating ? 'Cancel' : 'Discard changes');
  // The same address, so a plain link would not start over.
  if (!creating) cancel.addEventListener('click', (e) => { e.preventDefault(); ctx.rerender(); });
  const form = h('form', { class: ['form', 'role-form'], novalidate: true },
    errors.el,
    h('div', { class: 'form__row' }, name.el, desc.el),
    h('div', { class: 'stack' }, mat.el),
    h('div', { class: 'savebar' }, coupledBox, h('div', { class: 'savebar__row' }, barLine, cancel, submit)));

  // The role as the server has it now. Saving sends the whole permission list,
  // so a change someone else made since this page opened would be undone
  // without a word, and the differences shown before saving would be wrong.
  const roleNow = async () => {
    const r = await attempt(() => ctx.api.role(role.id, { signal: ctx.signal }));
    return r.value && Array.isArray(r.value.permissions) ? { value: r.value } : { error: r.error || new Error('unreadable') };
  };
  const sameRole = (now) => now.name === role.name && (now.description || '') === (role.description || '') && [...now.permissions].sort().join() === [...saved].sort().join();

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    if (submit.disabled) return;
    const checks = [
      [name, 'Name', validateRoleName(nameInput.value, others)],
      [desc, 'Description', validateRoleDescription(descInput.value)],
      [permField, 'Permissions', validateRolePermissions([...granted])],
    ];
    const problems = [];
    for (const [f, label, msg] of checks) { f.setError(msg); if (msg) problems.push({ field: f, label, message: msg }); }
    if (problems.length) { errors.show(problems); return; }
    errors.clear();
    const perms = catalogue.map((p) => p.id).filter((p) => granted.has(p));
    if (creating) {
      submit.disabled = true;
      submit.textContent = 'Creating…';
      try {
        const made = await ctx.api.createRole({ name: nameInput.value.trim(), description: descInput.value.trim(), permissions: perms });
        toast('ok', `Role created: ${made?.name || nameInput.value.trim()}. Assign it to a managed account from Accounts.`);
        ctx.navigate(isRoleId(made?.id) ? href('settings', 'roles', made.id) : '#/settings/roles');
      } catch (err) {
        errors.serverError(refusalMessage(err, { what: 'this role' }));
      } finally {
        submit.disabled = false;
        submit.textContent = 'Create role';
      }
      return;
    }
    const patch = {};
    if (nameInput.value.trim() !== role.name) patch.name = nameInput.value.trim();
    if (descInput.value.trim() !== (role.description || '')) patch.description = descInput.value.trim();
    const diff = permissionDiff(saved, perms, catalogue);
    if (diff.added.length || diff.removed.length) patch.permissions = perms;
    if (!Object.keys(patch).length) { toast('ok', 'Nothing changed.'); return; }
    const now = await roleNow();
    if (now.error) { errors.serverError(`The role could not be read as it is now, so nothing was saved. ${refusalMessage(now.error, { what: 'reading this role' })}`); return; }
    if (!sameRole(now.value)) { errors.serverError('Someone changed this role while you were editing it, so nothing was saved: your version would have undone theirs. Choose “Discard changes” to start from the role as it is now.'); return; }
    const affected = assignedTotal(now.value.assigned) || accounts.filter((a) => a.role === role.id).length;
    const ok = await confirmAction({
      title: `Save ${role.name}?`,
      consequence: patch.permissions ? diffSentence(diff, affected) : `Only the ${[patch.name !== undefined ? 'name' : '', patch.description !== undefined ? 'description' : ''].filter(Boolean).join(' and ')} change${patch.name !== undefined && patch.description !== undefined ? '' : 's'}; what the role allows stays the same.`,
      details: h('div', { class: 'stack' },
        patch.permissions ? diffList(diff, catalogue) : null,
        patch.name !== undefined ? h('p', null, 'Name: ', h('strong', null, role.name), ' → ', h('strong', null, patch.name)) : null,
        patch.permissions && diff.added.some((p) => catalogue.find((c) => c.id === p)?.risk === 'high') ? h('p', { class: 'muted' }, 'It adds a high-risk permission: the accounts holding this role can then grant access or change behaviour.') : null),
      targetLabel: 'Role', target: `${role.name} (${role.id})`,
      danger: false, confirmLabel: 'Save role',
      onConfirm: () => ctx.api.updateRole(role.id, patch),
    });
    if (!ok) return;
    toast('ok', `Saved ${patch.name || role.name}.${patch.permissions && affected ? ` ${plural(affected, 'account')} ${affected === 1 ? 'gets' : 'get'} the change on ${affected === 1 ? 'its' : 'their'} next request.` : ''}`);
    ctx.rerender();
  });

  del?.addEventListener('click', async () => {
    const now = await roleNow();
    if (now.error) { toast('error', `The role could not be read as it is now, so nothing was deleted. ${refusalMessage(now.error, { what: 'reading this role' })}`); return; }
    const affected = assignedTotal(now.value.assigned);
    const done = await confirmAction({
      title: `Delete ${role.name}?`,
      consequence: affected
        ? `It is assigned to ${plural(affected, 'account')}, so the server will refuse until they have another role. Nothing else changes.`
        : 'Nobody holds it. The role and its permission list are removed; the audit trail keeps the record.',
      targetLabel: 'Role', target: `${role.name} (${role.id})`,
      typed: String(role.name),
      confirmLabel: 'Delete role',
      onConfirm: () => ctx.api.deleteRole(role.id),
      refuse: (err) => inUseRefusal(err, role, accounts),
    });
    if (!done) return;
    toast('ok', `Role deleted: ${role.name}.`);
    ctx.navigate('#/settings/roles');
  });

  repaint();
  return h('div', { class: 'stack-lg' },
    h('div', { class: 'role-layout' },
      panel({ title: creating ? 'New custom role' : 'What it allows', body: form }),
      summary.el),
    role ? holdersPanel(role, accounts) : null,
    del ? h('p', { class: 'role-delete' }, del) : null);
}

export { CATALOGUE };
