// Application frame: one top bar with five areas, a second row with the pages
// of the current area, and on phones a tab bar with the areas at the bottom.
// Search, help, notifications, tenant and account stay at the right.

import { h, mount } from '../lib/dom.js';
import { toCan, ROUTE_PERMS, principalRoleName } from '../lib/perms.js';
import { tenantInfo } from '../lib/tenant.js';
import { authMethodLabel } from '../lib/auth.js';
import { formatDateTime, setTimeZone, zoneName } from '../lib/format.js';
import { setDefaultWindow } from '../lib/route.js';
import { icon, brandMark } from './icons.js';
import { parseDensity } from '../lib/viz.js';
import { popoverOrigin } from '../lib/motion.js';
import { lossNotice } from '../lib/loss.js';

export { brandMark };

// Navigation is data: five areas in the top bar, each with its pages in the
// second row. A screen appears here, in the palette and in the shortcut
// sheet by adding an item (and a route in lib/route.js plus a descriptor in
// screens/index.js). A screen whose permission (lib/perms.js ROUTE_PERMS)
// the principal lacks is left out everywhere, and an area with no page left
// is left out too. `help`: reached from the help button, not from an area.
export const NAV = [
  { group: 'Watch', icon: 'field', items: [
    { route: 'overview', label: 'Field', href: '#/overview', icon: 'field', keys: 'g o' },
    { route: 'events', label: 'Events', href: '#/events', also: ['event'], icon: 'events', keys: 'g e' },
    { route: 'digest', label: 'Digest', href: '#/digest', icon: 'digest', keys: 'g b' },
  ] },
  { group: 'Visitors', icon: 'users', items: [
    { route: 'sessions', label: 'Sessions', href: '#/sessions', also: ['attack_session'], icon: 'story', keys: 'g c' },
    { route: 'sources', label: 'Sources', href: '#/sources', also: ['source'], icon: 'sources', keys: 'g s' },
    { route: 'campaigns', label: 'Campaigns', href: '#/campaigns', also: ['campaign'], icon: 'campaign', keys: 'g m' },
    { route: 'techniques', label: 'Techniques', href: '#/techniques', icon: 'matrix', keys: 'g t' },
  ] },
  { group: 'Cases', icon: 'investigations', items: [
    { route: 'investigations', label: 'Investigations', href: '#/investigations', also: ['investigation'], icon: 'investigations', keys: 'g i' },
    { route: 'recommendations', label: 'Recommendations', href: '#/recommendations', icon: 'recommendations', keys: 'g r' },
    // Listed only when the server has the inbox.
    { route: 'inbox', label: 'Inbox', href: '#/inbox', icon: 'inbox', keys: 'g y', feature: 'notifications' },
  ] },
  { group: 'Decoys', icon: 'decoy', items: [
    { route: 'decoys', label: 'Decoys', href: '#/decoys', icon: 'decoy', keys: 'g d' },
    { route: 'honeytokens', label: 'Honeytokens', href: '#/honeytokens', icon: 'key', keys: 'g k' },
    { route: 'sensors', label: 'Sensors', href: '#/sensors', icon: 'sensors', keys: 'g n' },
    { route: 'rules', label: 'Rules', href: '#/rules', icon: 'rules', keys: 'g u' },
  ] },
  { group: 'System', icon: 'node', items: [
    { route: 'posture', label: 'Posture', href: '#/posture', icon: 'posture', keys: 'g p' },
    { route: 'node', label: 'Node', href: '#/node', icon: 'node' },
    { route: 'fleet', label: 'Fleet', href: '#/fleet', also: ['fleet_node'], icon: 'fleet', tag: 'Experimental' },
    { route: 'audit', label: 'Audit trail', href: '#/audit', icon: 'audit', keys: 'g a' },
    { route: 'settings', label: 'Settings', href: '#/settings', also: ['settings_account', 'settings_role'], icon: 'settings', keys: 'g ,' },
  ] },
  { group: 'Help', help: true, items: [
    { route: 'guide', label: 'Guide', href: '#/guide', icon: 'guide', keys: 'g h' },
  ] },
];

// Server features the interface found at sign-in (round 8: the inbox).
// A NAV item with `feature` is listed only while the feature is on.
const features = new Set();
const featureListeners = new Set();
export function setFeature(name, on) {
  if (on) features.add(name);
  else features.delete(name);
  for (const fn of featureListeners) fn();
}
export const hasFeature = (name) => !name || features.has(name);

export const isApple = () => /Mac|iPhone|iPad/.test(globalThis.navigator?.platform || globalThis.navigator?.userAgent || '');

// ---- Theme ---------------------------------------------------------------

const THEME_KEY = 'aegismesh.theme';
const THEMES = ['system', 'light', 'dark'];

function readTheme() {
  try {
    const v = globalThis.localStorage?.getItem(THEME_KEY);
    return THEMES.includes(v) ? v : 'system';
  } catch {
    return 'system';
  }
}

export function applyTheme(theme = readTheme()) {
  const root = document.documentElement;
  if (theme === 'system') root.removeAttribute('data-theme');
  else root.setAttribute('data-theme', theme);
  return theme;
}

const themeListeners = new Set();
const densityListeners = new Set();
const zoneListeners = new Set();

// Preferences (lib/prefs.js) own the theme, density, time zone, default
// window and motion. The top-bar controls hand a change to the store through
// this sink; the store applies it everywhere through applyPreferences().
let prefsSink = null;
let currentPrefs = { theme: readTheme(), density: 'comfortable', timezone: 'utc', default_window: '24h', reduce_motion: 'system' };
export function setPrefsSink(fn) {
  prefsSink = typeof fn === 'function' ? fn : null;
}

function changePref(patch) {
  if (prefsSink) return prefsSink(patch);
  applyPreferences({ ...currentPrefs, ...patch });
  return null;
}

// Apply a complete, parsed preferences object to the page.
export function applyPreferences(p) {
  currentPrefs = { ...currentPrefs, ...p };
  applyTheme(THEMES.includes(p.theme) ? p.theme : 'system');
  applyDensity(p.density);
  document.documentElement.toggleAttribute('data-reduce-motion', p.reduce_motion === 'on');
  setTimeZone(p.timezone);
  setDefaultWindow(p.default_window);
  for (const fn of themeListeners) fn(currentPrefs.theme);
  for (const fn of densityListeners) fn(parseDensity(currentPrefs.density));
  for (const fn of zoneListeners) fn();
}

// True when motion should be reduced: the operating system asks for it, or
// the operator chose "Always reduce" in Preferences.
export function prefersReducedMotion() {
  return document.documentElement.hasAttribute?.('data-reduce-motion') || Boolean(globalThis.matchMedia?.('(prefers-reduced-motion: reduce)').matches);
}

export function setTheme(next) {
  const theme = THEMES.includes(next) ? next : 'system';
  changePref({ theme });
  return theme;
}

export function cycleTheme() {
  return setTheme(THEMES[(THEMES.indexOf(currentPrefs.theme) + 1) % THEMES.length]);
}

const THEME_LABEL = { system: 'System', light: 'Light', dark: 'Dark' };

// Appearance lives in the account menu: a row of choices per preference, the
// current one pressed. Also in Settings, Preferences.
function choiceRow(label, options, listeners, current, pick) {
  const id = `menu-${label.toLowerCase()}`;
  const buttons = options.map(([v, text]) => {
    const b = h('button', { type: 'button' }, text);
    b.addEventListener('click', () => pick(v));
    return [v, b];
  });
  const paint = (now) => { for (const [v, b] of buttons) b.setAttribute('aria-pressed', String(v === now)); };
  listeners.add(paint);
  paint(current);
  return h('div', { class: 'menu__row' }, h('span', { class: 'menu__key', id }, label), h('div', { class: 'segmented', role: 'group', 'aria-labelledby': id }, buttons.map(([, b]) => b)));
}

const themeRow = () => choiceRow('Theme', THEMES.map((t) => [t, THEME_LABEL[t]]), themeListeners, currentPrefs.theme, setTheme);
const densityRow = () => choiceRow('Rows', [['comfortable', 'Comfortable'], ['compact', 'Compact']], densityListeners, parseDensity(currentPrefs.density), (density) => changePref({ density }));

// ---- Row density -----------------------------------------------------------
// Comfortable or compact rows, remembered in this browser (a convenience,
// like the theme). The stored value is parsed against a closed list.

const DENSITY_KEY = 'aegismesh.density';

function readDensity() {
  try {
    return parseDensity(globalThis.localStorage?.getItem(DENSITY_KEY));
  } catch {
    return 'comfortable';
  }
}

export function applyDensity(d = readDensity()) {
  document.documentElement.setAttribute('data-density', parseDensity(d));
}

// ---- Top-bar menus ------------------------------------------------------------

// Native popovers (light dismiss, Esc and the top layer come from the
// platform). Placement is computed geometry, written through CSSOM under the
// button that opens them, and the transform-origin points at that button so
// the 160ms entrance (components.css, .menu) grows out of it.
const menus = new Set();
function anchoredMenu(menu, button, { focusOnOpen } = {}) {
  menus.add(menu);
  menu.addEventListener('beforetoggle', (e) => {
    if (e.newState !== 'open') return;
    const r = button.getBoundingClientRect();
    const vw = document.documentElement.clientWidth;
    const right = Math.max(8, Math.round(vw - r.right));
    menu.style.top = `${Math.round(r.bottom + 6)}px`;
    menu.style.right = `${right}px`;
    menu.style.transformOrigin = popoverOrigin({ anchor: 'right', edge: vw - right, center: (r.left + r.right) / 2 });
  });
  menu.addEventListener('toggle', (e) => {
    const open = e.newState === 'open';
    button.setAttribute('aria-expanded', String(open));
    if (open) (focusOnOpen?.() || menu).focus();
  });
  button.setAttribute('aria-expanded', 'false');
  button.setAttribute('aria-controls', menu.id);
  return menu;
}

const hideMenu = (menu) => {
  try {
    menu.hidePopover?.();
  } catch {
    // Already closed.
  }
};

// The active tenant beside the principal. With several member tenants it
// opens a switcher; with one tenant named "default" nothing is drawn.
function tenantControl(session, onSwitchTenant) {
  const info = tenantInfo(session);
  if (!info.show) return null;
  if (!info.canSwitch) {
    return h('span', { class: ['top-tenant', 'top-tenant--static'], title: `Tenant: ${info.active}` },
      icon('tenant', { size: 'sm' }),
      h('span', { class: 'visually-hidden' }, 'Tenant: '),
      h('span', { class: 'top-tenant__name' }, info.active));
  }
  const button = h('button', { class: ['btn', 'btn--ghost', 'top-tenant'], type: 'button', popovertarget: 'tenant-menu', title: `Tenant: ${info.active}` },
    icon('tenant', { size: 'sm' }),
    h('span', { class: 'visually-hidden' }, 'Tenant: '),
    h('span', { class: 'top-tenant__name' }, info.active),
    h('span', { class: 'visually-hidden' }, '. Switch tenant'),
    icon('chevron-down', { size: 'xs' }));
  const items = info.tenants.map((t) => {
    const current = t === info.active;
    const item = h('button', { class: 'menu__item', type: 'button', 'aria-current': current ? 'true' : null, 'data-tenant': t },
      h('span', { class: 'menu__check', 'aria-hidden': 'true' }, current ? icon('check', { size: 'sm' }) : null),
      h('span', { class: 'menu__label' }, t),
      current ? h('span', { class: 'menu__hint' }, 'Current') : null);
    item.addEventListener('click', () => {
      hideMenu(menu);
      if (!current) onSwitchTenant?.(t);
    });
    return h('li', null, item);
  });
  const menu = h('div', { class: 'menu', id: 'tenant-menu', popover: 'auto', tabindex: '-1', 'aria-labelledby': 'tenant-menu-title' },
    h('p', { class: 'menu__title', id: 'tenant-menu-title' }, 'Switch tenant'),
    h('ul', { class: 'menu__list' }, items),
    h('p', { class: 'menu__note' }, 'This session acts in one tenant at a time. Switching reloads the current view and closes live streams. Isolation between tenants is logical: one process, one disk.'));
  anchoredMenu(menu, button, { focusOnOpen: () => menu.querySelector('.menu__item[aria-current="true"]') });
  return [button, menu];
}

// The principal's button and its account menu: identity, how the session
// signed in, when it expires, appearance, and sign out.
function accountControl(session, meta, onLogout, me) {
  const p = session?.principal || {};
  // A custom role's id is not a name: /me.role_name (round 6) says it.
  const role = p.role ? principalRoleName(p.role, me?.role_name) : 'Unknown role';
  const info = tenantInfo(session);
  const name = p.name || 'unknown';
  const initial = () => h('span', { class: 'top-user__avatar', 'aria-hidden': 'true' }, String(name).slice(0, 1).toUpperCase());
  const button = h('button', { class: ['btn', 'btn--ghost', 'top-user'], type: 'button', popovertarget: 'account-menu', title: `${name}, ${role}`, 'aria-label': `Account: ${name}, ${role}` }, initial());
  const signOut = h('button', { class: ['btn', 'btn--block'], type: 'button' }, icon('sign-out'), 'Sign out');
  const go = (href, ico, label) => h('li', null, h('a', { class: 'menu__item', href }, h('span', { class: 'menu__check', 'aria-hidden': 'true' }, icon(ico, { size: 'sm' })), h('span', { class: 'menu__label' }, label)));
  signOut.addEventListener('click', () => { hideMenu(menu); onLogout?.(); });
  const rows = [
    ['Signed in with', authMethodLabel(p.auth_method || 'token', meta)],
    info.show ? ['Tenant', info.active] : null,
    session?.expires_at ? ['Session expires', formatDateTime(session.expires_at)] : null,
  ].filter(Boolean);
  const menu = h('div', { class: 'menu', id: 'account-menu', popover: 'auto', tabindex: '-1', 'aria-labelledby': 'account-menu-title' },
    h('div', { class: 'menu__head' }, initial(),
      h('div', null,
        h('p', { class: 'menu__name', id: 'account-menu-title' }, name),
        h('p', { class: 'menu__sub' }, role))),
    h('ul', { class: 'menu__list' },
      go('#/settings/profile', 'user', 'Your profile'),
      go('#/settings/preferences', 'settings', 'Preferences'),
      go('#/settings/sessions', 'devices', 'Sessions'),
      go('#/settings/keys', 'key', 'API keys')),
    h('div', { class: 'menu__group' }, themeRow(), densityRow()),
    h('dl', { class: 'menu__kv' }, rows.map(([k, v]) => [h('dt', null, k), h('dd', null, v)])),
    signOut);
  anchoredMenu(menu, button);
  return [button, menu];
}

// Help: the guide, the shortcuts, and what this console is.
function helpControl(meta, { guide = true, onShortcuts } = {}) {
  const button = h('button', { class: ['btn', 'btn--ghost', 'btn--icon', 'top-help'], type: 'button', popovertarget: 'help-menu', title: 'Help', 'aria-label': 'Help' }, icon('help'));
  const item = (ico, label, hint) => [h('span', { class: 'menu__check', 'aria-hidden': 'true' }, icon(ico, { size: 'sm' })), h('span', { class: 'menu__label' }, label), hint ? h('kbd', null, hint) : null];
  const keys = h('button', { class: 'menu__item', type: 'button' }, item('keyboard', 'Keyboard shortcuts', '?'));
  keys.addEventListener('click', () => { hideMenu(menu); onShortcuts?.(); });
  const zone = h('p', null);
  const paint = () => { zone.textContent = `Times are shown in ${zoneName()}.`; };
  zoneListeners.add(paint);
  paint();
  const menu = h('div', { class: 'menu', id: 'help-menu', popover: 'auto', tabindex: '-1', 'aria-label': 'Help' },
    h('ul', { class: 'menu__list' },
      guide ? h('li', null, h('a', { class: 'menu__item', href: '#/guide', 'data-route': 'guide' }, item('guide', 'Guide', 'g h'))) : null,
      h('li', null, keys),
      h('li', null, h('a', { class: 'menu__item', href: 'https://github.com/metaforismo/AegisMesh/blob/master/docs/architecture/console-api.md' }, item('external', 'API contract')))),
    h('div', { class: 'menu__note' }, zone, h('p', null, `AegisMesh ${meta?.version || 'version unknown'}`)));
  anchoredMenu(menu, button);
  return [button, menu];
}

// ---- Shell -----------------------------------------------------------------

// The organisation name (round 6, /meta): plain text, capped, shown in the
// top bar and above the brand in the sidebar on phones.
// The current shell's print-time stamp; one listener for the page.
let printWhenOf = null;
globalThis.addEventListener?.('beforeprint', () => printWhenOf?.());

export function organizationText(v) {
  const s = typeof v === 'string' ? v.replace(/[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/g, '').trim() : '';
  return Array.from(s).slice(0, 80).join('');
}

// The dismissed line about past losses, for this tab.
const LOSS_KEY = 'aegismesh.loss-seen';
function lossSeen(key) {
  try {
    if (key) globalThis.sessionStorage?.setItem(LOSS_KEY, key);
    return globalThis.sessionStorage?.getItem(LOSS_KEY) || '';
  } catch {
    return '';
  }
}

export function createShell({ session, meta, me = null, can = null, onLogout, onSearch, onShortcuts, onSwitchTenant, bell = null }) {
  // A rebuilt shell (sign-in, tenant switch) replaces the old controls.
  themeListeners.clear();
  densityListeners.clear();
  zoneListeners.clear();
  featureListeners.clear();
  menus.clear();
  const allowed = toCan(can ?? session?.principal?.role);

  const areas = NAV.filter((g) => !g.help)
    .map((g) => ({ ...g, items: g.items.filter((i) => allowed(ROUTE_PERMS[i.route])) }))
    .filter((g) => g.items.length);
  const areaOf = (route) => areas.find((g) => g.items.some((i) => i.route === route || i.also?.includes(route)));
  let current = '';

  const areaLink = (g, tab) => {
    const a = h('a', { class: tab ? 'tabbar__link' : 'area-link', href: g.items[0].href, 'data-area': g.group },
      tab ? icon(g.icon, { size: 'lg' }) : null, h('span', null, g.group));
    return { g, a };
  };
  const top5 = areas.map((g) => areaLink(g, false));
  const tabs = areas.map((g) => areaLink(g, true));
  const nav = h('nav', { class: 'shell__areas', id: 'primary-nav', 'aria-label': 'Areas' }, h('ul'));
  const tabbar = h('nav', { class: 'tabbar', 'aria-label': 'Areas' }, h('ul'));

  const pageList = h('ul', { class: 'pages__list' });
  const pages = h('nav', { class: 'pages', 'aria-label': 'Pages' }, pageList);
  let here = null;
  const paintPages = () => {
    const area = areaOf(current);
    const items = (area?.items || []).filter((i) => hasFeature(i.feature));
    here = null;
    mount(pageList, items.map((i) => {
      const at = i.route === current ? 'page' : i.also?.includes(current) ? 'true' : null;
      const li = h('li', null, h('a', {
      class: 'nav-link', href: i.href, 'data-route': i.route,
      'aria-current': at, title: i.tag ? `${i.label} (${i.tag.toLowerCase()})` : null,
    }, i.label, i.tag ? h('span', { class: 'visually-hidden' }, ` (${i.tag.toLowerCase()})`) : null));
      if (at) here = li;
      return li;
    }));
    // An area opens on its first page this server and this role have; one
    // with nothing to open is not listed.
    for (const [bar, entries] of [[nav, top5], [tabbar, tabs]]) {
      mount(bar.firstChild, entries.map(({ g, a }) => {
        const first = g.items.find((i) => hasFeature(i.feature));
        if (!first) return null;
        a.setAttribute('href', first.href);
        if (g === area) a.setAttribute('aria-current', 'true');
        else a.removeAttribute('aria-current');
        return h('li', null, a);
      }));
    }
  };
  paintPages();
  featureListeners.add(paintPages);

  const orgTop = h('span', { class: 'top-org', title: 'Organisation' });
  // Every printed page opens with who it belongs to and when it was printed.
  const printOrg = h('span', { class: 'print-head__org' });
  const printWhen = h('span', { class: 'print-head__when' });
  const tenantName = tenantInfo(session).show ? tenantInfo(session).active : '';
  const printHead = h('div', { class: 'print-head', 'aria-hidden': 'true' },
    printOrg,
    h('span', { class: 'print-head__product' }, brandMark(), 'AegisMesh', tenantName ? `, tenant ${tenantName}` : ''),
    printWhen);
  const setOrganization = (v) => {
    const text = organizationText(v);
    for (const el of [orgTop, printOrg]) {
      el.textContent = text;
      el.hidden = !text;
    }
  };
  printWhenOf = () => {
    printWhen.textContent = `Printed ${formatDateTime(new Date().toISOString())}${session?.principal?.name ? ` by ${session.principal.name}` : ''}`;
  };
  printWhenOf();
  setOrganization(meta?.organization_name);

  const search = h('button', { class: ['btn', 'top-search'], type: 'button', 'aria-label': 'Search or jump to a page', 'aria-keyshortcuts': isApple() ? 'Meta+K' : 'Control+K' },
    icon('search'),
    h('span', { class: 'top-search__label' }, 'Search'),
    h('kbd', { class: 'top-search__kbd' }, isApple() ? '⌘K' : 'Ctrl K'));
  search.addEventListener('click', () => onSearch?.());

  const liveSlot = h('div', { class: 'top-live', 'aria-live': 'polite' });
  // Controls of the current screen that belong to the whole page (the time
  // window): filled by the screen, emptied on every route change.
  const toolSlot = h('div', { class: 'subbar__tools' });
  const top = h('header', { class: 'shell__top' },
    h('a', { class: 'brand', href: '#/overview', 'aria-label': 'AegisMesh, go to the field' }, brandMark(), h('span', { class: 'brand__word' }, 'AegisMesh')),
    orgTop,
    nav,
    h('div', { class: 'top-end' },
      search,
      bell ? [bell.button, bell.panel, bell.live] : null,
      helpControl(meta, { guide: allowed(ROUTE_PERMS.guide), onShortcuts }),
      tenantControl(session, onSwitchTenant),
      accountControl(session, meta, onLogout, me)));
  const sub = h('div', { class: 'subbar' }, pages, liveSlot, toolSlot);

  const main = h('main', { class: 'shell__main', id: 'main' });
  const root = h('div', { class: 'shell' },
    h('a', { class: 'skip-link', href: '#/skip' }, 'Skip to content'),
    printHead, top, sub, main, tabbar);
  // The skip link is a hash URL (CSP-friendly) intercepted here.
  root.firstChild.addEventListener('click', (e) => {
    e.preventDefault();
    main.querySelector('#page-title')?.focus();
  });

  // The sign-in banner after sign-in: one dismissible notice above the
  // screen, plain text (a Text node), never a modal.
  let notice = null;
  const showNotice = (text, onDismiss) => {
    notice?.remove();
    const close = h('button', { class: ['btn', 'btn--sm'], type: 'button' }, 'Dismiss');
    notice = h('section', { class: 'notice-bar', 'aria-label': 'Notice from your organisation' },
      h('p', { class: 'notice-bar__text' }, h('span', { class: 'notice-bar__from' }, meta?.organization_name ? `${organizationText(meta.organization_name)}: ` : 'Your organisation: '), String(text)),
      close);
    close.addEventListener('click', () => {
      notice?.remove();
      notice = null;
      onDismiss?.();
      main.querySelector('#page-title')?.focus({ preventScroll: true });
    });
    sub.before(notice);
  };

  // Evidence being lost (GET /node): one line over every screen, because
  // each count under it is then missing something. While the disk is low it
  // cannot be dismissed; about the past it can, until the count grows.
  let lossKey = '';
  let lossLine = null;
  const setNode = (node) => {
    const l = lossNotice(node);
    if ((l?.key || '') === lossKey) return;
    lossKey = l?.key || '';
    lossLine?.remove();
    lossLine = null;
    if (!l || (l.level !== 'now' && lossSeen() === l.key)) return;
    const close = l.level === 'now' ? null : h('button', { class: ['btn', 'btn--ghost', 'btn--icon', 'btn--sm'], type: 'button', 'aria-label': 'Dismiss', title: 'Dismiss' }, icon('close', { size: 'sm' }));
    lossLine = h('div', { class: ['loss-bar', `loss-bar--${l.level}`], role: 'status' },
      icon('warn', { size: 'sm' }),
      h('p', null, h('strong', null, l.title), ' ', h('span', null, l.detail)),
      h('a', { href: '#/node' }, l.level === 'now' ? 'What to do' : 'Details'), close);
    close?.addEventListener('click', () => { lossSeen(l.key); lossLine?.remove(); lossLine = null; });
    // The Node page opens with the same thing at length.
    lossLine.hidden = current === 'node';
    sub.after(lossLine);
  };

  return {
    root, main, liveSlot, toolSlot, nav, setOrganization, showNotice, setNode,
    setActive(routeName) {
      // A route change (palette, g-sequence, back) closes the top-bar menus.
      for (const m of menus) hideMenu(m);
      if (bell) hideMenu(bell.panel);
      current = routeName;
      if (lossLine) lossLine.hidden = routeName === 'node';
      paintPages();
      // On phones the page row scrolls: keep the current page in view.
      if (here && pages.scrollWidth > pages.clientWidth) pages.scrollLeft = Math.max(0, here.offsetLeft - 24);
    },
  };
}
