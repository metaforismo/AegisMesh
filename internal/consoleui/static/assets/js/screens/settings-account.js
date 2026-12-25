// Settings, your account: profile, preferences, sessions and API keys.

import { h, mount } from '../lib/dom.js';
import { ApiError, describeError } from '../lib/api.js';
import { isMissingEndpoint, plural } from '../lib/insight.js';
import { formatDateTime, formatDurationMs, formatMoment } from '../lib/format.js';
import { glossaryEntry } from '../lib/glossary.js';
import { PREF_SOURCES } from '../lib/prefs.js';
import {
  roleText, sourceMeta, kindLabel, authLabel, keyStatusMeta, EXPIRY_DEFAULT, expiryLabel, ownExpiryOptions, otherActiveKeys,
  validateKeyLabel, isSessionHandle, isKeyId, keysLine, sentence,
} from '../lib/settings.js';
import { panel, kv, table, badge, chip, timeEl, copyable, banner, empty, toast, helpTip, failureState } from '../ui/components.js';
import { confirmAction, keyReveal, formField, choices, errorSummary, wireForm, olderServerState } from '../ui/settings-kit.js';
import { icon } from '../ui/icons.js';
import { CATALOGUE, groupCatalogue, roleSummary, principalRoleName, isRoleId } from '../lib/perms.js';
import { href } from '../lib/route.js';
import { NOTIFICATION_KINDS, KIND_META, PREF_SEVERITIES, ALWAYS_ON, parseNotifyPrefs, mergeNotifyPrefs, readToastPref, writeToastPref } from '../lib/notify.js';

// "in 3 h" / "expired" for times ahead (sessions, keys).
export function formatUntil(value, now = Date.now()) {
  const t = Date.parse(value);
  if (Number.isNaN(t)) return '—';
  if (t <= now) return 'expired';
  return `in ${formatDurationMs(t - now)}`;
}

export function untilEl(value) {
  const full = formatDateTime(value);
  if (full === '—') return h('span', { class: 'muted' }, '—');
  return h('time', { class: 'reltime', datetime: value, title: full }, formatUntil(value), h('span', { class: 'visually-hidden' }, ` (${full})`));
}

const sectionError = (err, retry) => failureState({ ...describeError(err), retry: true, actions: [] }, retry);

// ---- Profile -----------------------------------------------------------------

function profile(v) {
  const { me, ctx } = v;
  const p = ctx.session?.principal || {};
  const who = me || { name: p.name, role: p.role, auth_method: p.auth_method, tenant: ctx.session?.tenant, tenants: ctx.session?.tenants || [] };
  const rt = roleText(who.role);
  // A custom role (round 6) has no fixed text: its name from /me.
  const roleLabel = principalRoleName(who.role, me?.role_name);
  const src = me ? sourceMeta(me.source) : null;
  const tenants = Array.isArray(who.tenants) ? who.tenants : [];
  v.title = `Signed in as ${who.name || 'unknown'}, ${roleLabel}`;
  v.about = [
    src ? [src.long, src.why] : null,
    ['Your role', `${rt.can.length ? `${rt.summary} ` : ''}The server checks every request against its current permissions; this page explains them, it does not grant anything. A change takes effect on your next request.`],
    ['Who can change it', 'Your role and tenants are set by an admin, the config file or the identity provider.'],
  ].filter(Boolean);
  const account = panel({
    title: 'Your account',
    actions: helpTip(glossaryEntry('account')),
    body: kv([
      ['Name', who.name || '—'],
      me ? ['Account id', copyable(me.id, { label: 'account id' })] : null,
      me ? ['Kind', kindLabel(me.kind)] : null,
      ['Role', h('span', { class: 'stack-tight' }, h('strong', null, roleLabel), isRoleId(who.role) && ctx.can?.('accounts.read') ? h('a', { href: href('settings', 'roles', who.role) }, 'Open the role') : null)],
      ['Tenants', tenants.length ? h('span', { class: 'chip-row' }, tenants.map((t) => chip(t, { mono: true }))) : '—'],
      ['Active tenant', who.tenant ? h('code', null, who.tenant) : '—'],
      ['Signed in with', authLabel(who.auth_method || 'token')],
      src ? ['Comes from', src.long] : null,
      me ? ['Created', me.created_at ? timeEl(me.created_at) : h('span', { class: 'muted' }, 'Not recorded')] : null,
      me ? ['Last seen', me.last_seen_at ? timeEl(me.last_seen_at, { relative: true }) : '—'] : null,
      ctx.session?.expires_at ? ['This session expires', untilEl(ctx.session.expires_at)] : null,
    ]),
  });
  const rolePanel = Array.isArray(me?.permissions) ? permissionsPanel(me.permissions, roleLabel) : panel({
    title: `What the ${rt.label.toLowerCase()} role can do`,
    body: h('div', { class: 'role-lists' },
      h('div', null, h('p', { class: 'caps' }, 'Can'), h('ul', { class: ['role-list', 'role-list--can'] }, rt.can.map((t) => h('li', null, icon('check', { size: 'sm' }), h('span', null, t))))),
      rt.cannot.length ? h('div', null, h('p', { class: 'caps' }, 'Cannot'), h('ul', { class: ['role-list', 'role-list--cannot'] }, rt.cannot.map((t) => h('li', null, icon('close', { size: 'sm' }), h('span', null, t))))) : null),
  });
  return h('div', { class: 'stack-lg' },
    v.meMissing ? banner('info', 'This server does not provide account management yet', 'What is shown comes from your sign-in session. Update the server to see your account id, source and history, and to manage sessions and API keys.') : null,
    v.meError ? banner('warn', 'Your account details could not be loaded', `${describeError(v.meError).detail} What is shown comes from your sign-in session.`) : null,
    h('div', { class: ['grid', 'grid--2'] }, account, rolePanel));
}

// Your permissions in plain language, grouped as the catalogue groups them
// (round 6, from /me.permissions). It explains; the server decides.
function permissionsPanel(perms, roleLabel) {
  const s = roleSummary(perms, CATALOGUE);
  const groups = groupCatalogue(s.can);
  return panel({
    title: 'What your role allows',
    meta: `${s.can.length + s.unknown.length} of ${CATALOGUE.length} permissions`,
    body: h('div', { class: 'stack' },
      h('div', { class: 'perm-plain' }, groups.map((g) => h('div', { class: 'perm-plain__group' },
        h('p', { class: 'caps' }, g.group),
        h('ul', { class: ['role-list', 'role-list--can'] }, g.items.map((p) => h('li', null, icon('check', { size: 'sm' }), h('span', null, p.label))))))),
      s.unknown.length ? h('p', { class: 'muted' }, 'Also: ', s.unknown.map((id, i) => [i ? ', ' : '', h('code', null, id)]), ' (permissions this console does not describe yet).') : null,
      s.cannot.length ? h('details', { class: 'perm-plain__not' },
        h('summary', null, `Not included (${s.cannot.length})`),
        h('ul', { class: ['role-list', 'role-list--cannot'] }, s.cannot.map((p) => h('li', null, icon('close', { size: 'sm' }), h('span', null, p.label))))) : null),
  });
}

// ---- Preferences ----------------------------------------------------------------

const PREF_ROWS = [
  { key: 'timezone', legend: 'Time zone', options: [['utc', 'UTC'], ['local', 'Local time']], hint: 'UTC matches other machines’ logs.' },
  { key: 'default_window', legend: 'Default time window', options: [['1h', '1 hour'], ['24h', '24 hours'], ['7d', '7 days']] },
  { key: 'density', legend: 'Row density', options: [['comfortable', 'Comfortable'], ['compact', 'Compact']] },
  { key: 'theme', legend: 'Color theme', options: [['system', 'Match the system'], ['light', 'Light'], ['dark', 'Dark']] },
  { key: 'reduce_motion', legend: 'Motion', options: [['system', 'Follow the system'], ['on', 'Always reduce']] },
];

function preferences(v) {
  const { ctx } = v;
  const store = ctx.prefs;
  v.about = [['Where they are kept', 'With your account when the server stores them, so they follow you to any browser; in this browser otherwise. Changes apply at once.'], ['On paper', 'Printing always uses the light palette.']];
  const status = h('p', { class: ['pref-status'], role: 'status', 'aria-live': 'polite' });
  const sourceLine = h('span', null);
  const example = h('span', { class: 'num' });
  const paintSource = () => {
    sourceLine.textContent = store.source() === 'server'
      ? `${PREF_SOURCES.server}.`
      : `${PREF_SOURCES.browser}${v.meMissing ? ': this server does not store preferences yet.' : '.'}`;
    example.textContent = formatDateTime(new Date().toISOString());
  };
  const groups = new Map();
  const rows = PREF_ROWS.map((row) => {
    const group = choices({
      legend: row.legend, name: `pref-${row.key}`, options: row.options, value: store.get()[row.key], hint: row.hint,
      onChange: (value) => {
        const prev = store.get()[row.key];
        status.textContent = 'Saving…';
        store.update({ [row.key]: value }).then(() => {
          status.textContent = `${row.legend}: ${row.options.find(([x]) => x === value)?.[1] || value}. ${store.source() === 'server' ? 'Saved to your account.' : 'Saved in this browser.'}`;
          paintSource();
        }, (err) => {
          group.set(prev);
          status.textContent = `${row.legend} was not saved, so the previous value is back. ${sentence(describeError(err).detail)}`;
          toast('error', `Could not save ${row.legend.toLowerCase()}: ${sentence(describeError(err).detail)} The previous value is back.`);
        });
      },
    });
    groups.set(row.key, group);
    return h('div', { class: 'pref-row' }, group.el,
      row.key === 'timezone' ? h('p', { class: 'pref-row__example' }, 'Now: ', example) : null);
  });
  // The top-bar theme and density controls change the same store.
  v.cleanups.push(store.subscribe((p) => {
    for (const [k, g] of groups) g.set(p[k]);
    paintSource();
  }));
  paintSource();
  return panel({
    title: 'Display and time',
    meta: sourceLine,
    body: h('div', { class: 'pref-list' }, rows, status),
  });
}

// ---- Sessions ---------------------------------------------------------------------

export function sessionsTable(items, { onRevoke, showAccount = false, accountCell } = {}) {
  return table({
    caption: 'Signed-in sessions',
    columns: [
      showAccount ? { label: 'Account', cell: (s) => accountCell(s) } : null,
      { label: 'Client', cell: (s) => h('span', { class: 'stack-tight' }, h('span', { class: 'session-client' }, icon('devices', { size: 'sm' }), String(s.client || 'Unknown client')), s.current ? badge('info', 'This browser') : null) },
      { label: 'Signed in with', cell: (s) => authLabel(s.auth_method) },
      { label: 'Address', cell: (s) => h('code', null, String(s.remote || '—')) },
      { label: 'Started', cell: (s) => timeEl(s.created_at, { relative: true }), sort: (s) => Date.parse(s.created_at) || null, sortFirst: 'desc' },
      { label: 'Last active', cell: (s) => timeEl(s.last_seen_at, { relative: true }), sort: (s) => Date.parse(s.last_seen_at) || null, sortFirst: 'desc' },
      { label: 'Expires', cell: (s) => h('span', { class: 'stack-tight' }, untilEl(s.expires_at), s.idle_expires_at ? h('span', { class: 'muted' }, 'idle ', untilEl(s.idle_expires_at)) : null) },
      // Without onRevoke (a principal that may not sign others out), the
      // column says so instead of offering a button the server would refuse.
      { label: 'Action', cell: (s) => (isSessionHandle(s.handle) && (onRevoke || s.current) ? h('button', {
        class: ['btn', 'btn--sm', s.current ? '' : 'btn--danger'], type: 'button',
        'aria-label': s.current ? 'Sign out of this browser' : `Revoke the session from ${s.client || 'an unknown client'} at ${s.remote || 'an unknown address'}`,
        on: { click: (e) => onRevoke?.(s, e.currentTarget) },
      }, s.current ? 'Sign out' : 'Revoke') : h('span', { class: 'muted', title: 'Signing out other accounts needs the session management permission' }, '—')) },
    ].filter(Boolean),
    rows: items,
  });
}

export async function revokeSessionFlow(ctx, s, { revoke, after, who = 'your account' }) {
  const ok = await confirmAction({
    title: s.current ? 'Sign out of this browser?' : 'Revoke this session?',
    consequence: s.current
      ? 'This browser is signed out now. Signing in again needs a token, an API key or single sign-on.'
      : `That browser is signed out at its next request, and its live views stop. Other sessions of ${who} are not affected.`,
    targetLabel: 'Session',
    target: `${s.client || 'Unknown client'} · ${s.remote || 'unknown address'} · ${s.handle}`,
    confirmLabel: s.current ? 'Sign out' : 'Revoke session',
    onConfirm: () => revoke(s.handle),
    refusal: { what: 'revoking this session' },
  });
  if (!ok) return;
  if (s.current) {
    ctx.signedOut();
    return;
  }
  toast('ok', `Session revoked: ${s.client || 'unknown client'} at ${s.remote || 'unknown address'}.`);
  await after();
}

async function sessions(v) {
  const { ctx } = v;
  if (v.meMissing) return olderServerState();
  v.about = [['Sessions', 'One ends when it expires, when it is idle too long, or when it is revoked. Revoke any you do not recognise; revoking this browser’s signs you out.']];
  const holder = h('div');
  const load = async () => {
    let res;
    try {
      res = await ctx.api.mySessions({ signal: ctx.signal });
    } catch (err) {
      if (err?.name === 'AbortError') return;
      mount(holder, isMissingEndpoint(err) ? olderServerState() : panel({ body: sectionError(err, load) }));
      return;
    }
    const items = Array.isArray(res?.items) ? res.items : [];
    v.title ||= items.length === 1 ? 'One active sign-in, this one' : `${items.length} active sign-ins`;
    const others = items.filter((s) => !s.current && isSessionHandle(s.handle));
    const revokeOthers = others.length ? h('button', { class: ['btn', 'btn--danger'], type: 'button' }, 'Sign out all other sessions') : null;
    revokeOthers?.addEventListener('click', async () => {
      // Who is signed in now, not when the page was drawn: "every other
      // session" has to include one that began since.
      let others;
      try {
        const now = await ctx.api.mySessions({ signal: ctx.signal });
        others = (Array.isArray(now?.items) ? now.items : []).filter((s) => !s.current && isSessionHandle(s.handle));
      } catch (err) {
        if (err?.name !== 'AbortError') toast('error', 'The list of sessions could not be read as it is now, so none was signed out. Try again.');
        return;
      }
      if (!others.length) { toast('ok', 'There is no other session now.'); await load(); return; }
      const ok = await confirmAction({
        title: 'Sign out every other session?',
        consequence: `${others.length} other ${others.length === 1 ? 'session is' : 'sessions are'} signed out at their next request. This browser stays signed in.`,
        confirmLabel: `Sign out ${others.length}`,
        onConfirm: async () => {
          const results = await Promise.allSettled(others.map((s) => ctx.api.revokeMySession(s.handle)));
          const failed = results.filter((r) => r.status === 'rejected').length;
          if (failed === others.length) throw results.find((r) => r.status === 'rejected').reason;
          return { failed };
        },
      });
      if (!ok) return;
      toast(ok.failed ? 'error' : 'ok', ok.failed ? `${others.length - ok.failed} sessions signed out; ${ok.failed} could not be revoked. Reload to check.` : 'Every other session is signed out.');
      await load();
    });
    mount(holder, panel({
      title: 'Your sessions', flush: true,
      actions: revokeOthers,
      body: items.length ? sessionsTable(items, {
        onRevoke: (s) => revokeSessionFlow(ctx, s, { revoke: (handle) => ctx.api.revokeMySession(handle), after: load }),
      }) : empty('No sessions listed', ''),
    }));
  };
  await load();
  return holder;
}

// ---- API keys ------------------------------------------------------------------------

export function keysTable(items, { onRevoke, caption = 'API keys' }) {
  return table({
    caption,
    columns: [
      { label: 'Label', className: 'col-summary', cell: (k) => h('span', { class: 'stack-tight' }, h('span', { class: 'key-label' }, String(k.label || '—')), h('code', { class: 'muted' }, `${String(k.prefix || 'amk_')}…`)), sort: (k) => String(k.label || '').toLowerCase() },
      { label: 'Status', cell: (k) => { const m = keyStatusMeta(k.status); return badge(m.badge, m.label); } },
      { label: 'Created', cell: (k) => h('span', { class: 'stack-tight' }, timeEl(k.created_at, { relative: true }), k.created_by ? h('span', { class: 'muted' }, `by ${k.created_by}`) : null), sort: (k) => Date.parse(k.created_at) || null, sortFirst: 'desc' },
      { label: 'Expires', cell: (k) => (k.status === 'revoked' ? h('span', { class: 'stack-tight' }, h('span', null, 'revoked'), timeEl(k.revoked_at, { relative: true })) : untilEl(k.expires_at)), sort: (k) => Date.parse(k.expires_at) || null },
      { label: 'Last used', cell: (k) => (k.last_used_at ? timeEl(k.last_used_at, { relative: true }) : h('span', { class: 'muted' }, 'never')), sort: (k) => Date.parse(k.last_used_at) || null, sortFirst: 'desc' },
      { label: 'Action', cell: (k) => (k.status === 'active' && isKeyId(k.id) && onRevoke ? h('button', {
        class: ['btn', 'btn--sm', 'btn--danger'], type: 'button', 'aria-label': `Revoke key ${k.label}`, on: { click: () => onRevoke(k) },
      }, 'Revoke') : h('span', { class: 'muted' }, '—')) },
    ],
    rows: items,
  });
}

// Revoking one key is not ending the access of its owner. `readNow` asks for
// the keys as they are at the click; `disable` (administrators, where it can
// be done) is offered beside the count of the others.
export async function revokeKeyFlow(k, { revoke, after, readNow, owner = '', disable = null }) {
  let others = null;
  try {
    const now = await readNow();
    const mine = (now?.items || now?.keys || []).find((x) => x.id === k.id);
    if (mine && mine.status !== 'active') { toast('error', `This key is already ${mine.status}.`); await after(); return; }
    others = otherActiveKeys(now, k);
  } catch (err) {
    if (err?.name === 'AbortError') return;
  }
  const whose = owner || 'you';
  const left = others === null ? banner('warn', `It could not be checked whether ${whose} ${owner ? 'has' : 'have'} other keys`, 'Any other key keeps working.')
    : others ? banner('warn', `${plural(others, 'other key')} of ${owner || 'yours'} still ${others === 1 ? 'works' : 'work'}`, owner ? 'Revoking this one does not end the access. To end it, disable the account.' : `Whoever holds ${others === 1 ? 'it' : 'one of them'} can still sign in as you.`)
      : h('p', { class: 'note' }, owner ? `It is the only key of ${owner} that works.` : 'It is your only key that works.');
  let instead = false;
  const offer = disable && others !== 0 ? h('button', { class: ['btn', 'btn--sm'], type: 'button' }, 'Disable the account instead') : null;
  offer?.addEventListener('click', () => { instead = true; offer.closest('dialog')?.close(); });
  return confirmAction({
    title: 'Revoke this API key?',
    consequence: `Anything that uses it (a script, a SIEM pull) is refused from its next request. This cannot be undone${others === 0 ? `; ${owner || 'you'} can be given a new one` : ''}.`,
    details: [left, offer ? h('div', { class: 'btn-row' }, offer) : null],
    targetLabel: 'Key',
    target: `${k.label} (${k.prefix}…)`,
    typed: String(k.label || ''),
    confirmLabel: 'Revoke key',
    onConfirm: () => revoke(k.id),
    refusal: { what: 'revoking this key' },
  }).then(async (done) => {
    if (instead) { await disable(); return; }
    if (!done) return;
    const n = Number.isInteger(done.active_keys_left) ? done.active_keys_left : others;
    toast('ok', `Key revoked: ${k.label}.${n ? ` ${plural(n, 'other key')} of ${owner || 'yours'} still ${n === 1 ? 'works' : 'work'}.` : ''}`);
    await after();
  });
}

// The create form: a label and a lifetime. `create(body)` returns the
// minted key; the reveal panel shows its token once.
// `latest` and `rule` come from the own keys: how long such a key can last at
// most, and the server's sentence on why.
export function createKeyForm({ create, onMinted, owner = '', limits = null, latest = null, rule = '' }) {
  const lifetimes = ownExpiryOptions(limits, latest);
  const summary = errorSummary();
  const labelField = formField({
    label: 'Label',
    control: h('input', { class: 'input', type: 'text', name: 'label', maxlength: 64, autocomplete: 'off', spellcheck: 'false', placeholder: owner ? 'for example laptop, or nightly export' : 'for example nightly export' }),
    hint: 'Where it will be used, so you know what stops if you revoke it. Never put a secret here.',
  });
  const expiry = choices({ legend: 'Expires after', name: 'expiry', options: [...lifetimes.presets.map((d) => [String(d), expiryLabel(d)]), ...(lifetimes.rest ? [['rest', `When yours does, ${formatMoment(lifetimes.rest)}`]] : [])], value: lifetimes.def ? String(lifetimes.def) : 'rest', hint: lifetimes.rest && typeof rule === 'string' ? rule : undefined });
  const submit = h('button', { class: ['btn', 'btn--primary'], type: 'submit' }, icon('plus', { size: 'sm' }), 'Create key');
  const form = h('form', { class: 'form', novalidate: true },
    summary.el,
    h('div', { class: 'form__row' }, labelField.el, expiry.el),
    h('div', { class: 'form__actions' }, submit, h('span', { class: 'field__hint' }, owner ? `The key acts as ${owner}, with its role.` : 'The key acts as you, with your role.')));
  wireForm(form, {
    submit, busyLabel: 'Creating…', summary,
    checks: [{ field: labelField, label: 'Label', validate: () => validateKeyLabel(labelField.control.value) }],
    onSubmit: async () => {
      // Without a number of days the key lasts as long as it may.
      let minted = await create({ label: labelField.control.value.trim(), ...(expiry.value() === 'rest' ? {} : { expires_in_days: Number(expiry.value()) || lifetimes.def || EXPIRY_DEFAULT }) });
      labelField.control.value = '';
      onMinted(minted);
      minted = null;
    },
  });
  return form;
}

async function keys(v) {
  const { ctx, me } = v;
  if (v.meMissing) return olderServerState();
  v.about = [['API keys', 'For a script or integration that calls the console API as you. A key stops working at the end of its lifetime; shorter is safer. Name what uses it, so you know what breaks if you revoke it.']];
  if (me && !me.capabilities?.manage_own_keys) {
    return panel({ body: empty('Your account cannot create API keys', me.source === 'oidc'
      ? 'Single sign-on identities are owned by the identity provider, so this server does not let them mint keys. Ask an admin for a managed service account instead.'
      : `The server does not allow ${me.role || 'this'} accounts to manage their own keys. Ask an admin for a managed service account if a script needs access.`, null, { icon: 'key' }) });
  }
  const revealSlot = h('div');
  const listSlot = h('div');
  let reveal = null;
  let mine = null;
  v.cleanups.push(() => reveal?.destroy());
  const load = async () => {
    let res;
    try {
      res = await ctx.api.myKeys({ signal: ctx.signal });
    } catch (err) {
      if (err?.name === 'AbortError') return;
      if (err instanceof ApiError && err.status === 403) {
        mount(listSlot, panel({ body: empty('Your account cannot create API keys', 'The server refused to list keys for this account. Ask an admin for a managed service account if a script needs access.', null, { icon: 'key' }) }));
        return;
      }
      mount(listSlot, isMissingEndpoint(err) ? olderServerState() : panel({ body: sectionError(err, load) }));
      return;
    }
    mine = res;
    const items = Array.isArray(res?.items) ? res.items : [];
    mount(listSlot, panel({
      title: 'Your API keys', flush: true, meta: keysLine(items),
      body: items.length ? keysTable(items, { onRevoke: (k) => revokeKeyFlow(k, { revoke: (id) => ctx.api.revokeMyKey(id), readNow: () => ctx.api.myKeys({ signal: ctx.signal }), after: load }) })
        : empty('No API keys yet', '', null, { icon: 'key' }),
    }));
  };
  const formSlot = h('div');
  const buildForm = () => createKeyForm({
    latest: mine?.latest_expiry, rule: mine?.rule,
    create: (body) => ctx.api.createMyKey(body),
    onMinted: (minted) => {
      reveal?.destroy();
      reveal = keyReveal(minted, { onDone: () => { reveal = null; toast('ok', 'The key is no longer shown on this page.'); } });
      mount(revealSlot, reveal.el);
      reveal.focus();
      load();
    },
  });
  await load();
  mount(formSlot, buildForm());
  return h('div', { class: 'stack-lg' },
    revealSlot,
    panel({ title: 'Create an API key', actions: helpTip(glossaryEntry('apikey')), body: formSlot }),
    listSlot);
}

// ---- Notifications (round 8) ----------------------------------------------------

const browserStore = () => {
  try {
    return globalThis.localStorage || null;
  } catch {
    return null;
  }
};

// Per-kind toggles with what each one means, the minimum severity, and the
// one on-screen notice for critical items (kept in this browser). Each
// change saves at once; saves run one after another, so an early answer
// never overwrites a later choice, and a refusal puts the previous value
// back on screen.
async function notifications(v) {
  const { ctx } = v;
  v.about = [['Notifications', 'They stay in this console; nothing is sent anywhere. While this tab is visible, a critical one may show one quiet notice, at most once a minute; everything else only changes the count on the bell.']];
  let current;
  try {
    current = parseNotifyPrefs(await ctx.api.notificationPrefs({ signal: ctx.signal }));
  } catch (err) {
    if (err?.name === 'AbortError' || (err instanceof ApiError && err.status === 401)) throw err;
    if (isMissingEndpoint(err)) {
      return olderServerState({ title: 'This server does not keep notifications yet', detail: 'The console is newer than the AegisMesh server answering it. Once the server provides the inbox, the bell appears in the top bar and its settings appear here.' });
    }
    return sectionError(err, () => ctx.rerender());
  }
  const status = h('p', { class: 'pref-status', role: 'status', 'aria-live': 'polite' });
  let chain = Promise.resolve();
  const save = (patch, undo, what) => {
    const merged = mergeNotifyPrefs(current, patch);
    if (!merged.patch) return;
    const before = current;
    current = merged.prefs;
    status.textContent = 'Saving…';
    chain = chain.then(() => ctx.api.putNotificationPrefs(merged.patch)).then((res) => {
      current = parseNotifyPrefs(res || current);
      status.textContent = `${what} Saved to your account.`;
    }, (err) => {
      current = before;
      undo();
      status.textContent = `Not saved, so the previous choice is back. ${sentence(describeError(err).detail)}`;
      toast('error', `Could not save the notification setting: ${sentence(describeError(err).detail)} The previous choice is back.`);
    });
  };

  const rows = NOTIFICATION_KINDS.map((k) => {
    const meta = KIND_META[k];
    const id = `ntf-kind-${k}`;
    // Always on: said in words, never a disabled box.
    if (k === ALWAYS_ON) {
      return h('li', { class: ['ntoggle', 'ntoggle--fixed'] },
        h('p', { class: 'ntoggle__label' }, h('span', { class: 'ntoggle__always' }, 'Always on'), icon(meta.icon, { size: 'sm' }), h('span', { class: 'ntoggle__name' }, meta.name)),
        h('p', { class: 'ntoggle__why' }, meta.describe));
    }
    const input = h('input', { type: 'checkbox', id, name: id, 'aria-describedby': `${id}-why`, prop: { checked: current.kinds[k] } });
    input.addEventListener('change', () => {
      const on = input.checked;
      save({ kinds: { [k]: on } }, () => { input.checked = !on; }, `${meta.name}: ${on ? 'on' : 'off'}.`);
    });
    return h('li', { class: 'ntoggle' },
      h('label', { class: 'ntoggle__label', for: id }, input, icon(meta.icon, { size: 'sm' }), h('span', { class: 'ntoggle__name' }, meta.name)),
      h('p', { class: 'ntoggle__why', id: `${id}-why` }, meta.describe));
  });

  const sev = choices({
    legend: 'Minimum severity', name: 'ntf-min-severity', value: current.min_severity, compact: true,
    options: PREF_SEVERITIES.map((x) => [x, x[0].toUpperCase() + x.slice(1)]),
    hint: 'Lower ones are neither listed nor counted. Your account’s own notices ignore this.',
    onChange: (x) => {
      const prev = current.min_severity;
      save({ min_severity: x }, () => sev.set(prev), `Minimum severity: ${x}.`);
    },
  });

  const store = browserStore();
  const toastId = 'ntf-toast';
  const toastBox = h('input', { type: 'checkbox', id: toastId, 'aria-describedby': `${toastId}-why`, prop: { checked: readToastPref(store) } });
  const toastStatus = h('p', { class: 'pref-status', role: 'status', 'aria-live': 'polite' });
  toastBox.addEventListener('change', () => {
    const ok = writeToastPref(store, toastBox.checked);
    toastStatus.textContent = ok ? `Critical notice: ${toastBox.checked ? 'on' : 'off'}. Saved in this browser.` : 'This browser does not keep the choice; it applies until the page is closed.';
  });

  return h('div', { class: 'stack-lg' },
    panel({
      title: 'What reaches your inbox',
      body: [h('ul', { class: 'ntoggles' }, rows), h('div', { class: 'ntoggles__sev' }, sev.el), status],
    }),
    panel({
      title: 'On screen',
      meta: 'This browser only',
      body: [
        h('div', { class: 'ntoggle' },
          h('label', { class: 'ntoggle__label', for: toastId }, toastBox, icon('bell', { size: 'sm' }), h('span', { class: 'ntoggle__name' }, 'One notice for critical items')),
          h('p', { class: 'ntoggle__why', id: `${toastId}-why` }, 'At most one a minute, while this tab is visible.')),
        toastStatus,
      ],
    }));
}

const SECTIONS = { profile, preferences, sessions, keys, notifications };

export default {
  async render(id, v) {
    const fn = SECTIONS[id] || profile;
    return fn(v);
  },
};
