// Screen registry: route name → screen descriptor.
//
// Screen modules load on first visit (or on nav hover/focus), so the entry
// graph stays small. Each descriptor carries what the shell needs before the
// module arrives: title, minimum role, skeleton shape, the drawer-aware view
// key, and a data prefetch for hover. Specifiers are string literals; the
// embed test checks each one resolves.

import { h, mount } from '../lib/dom.js';
import { normalizeWindow, normalizeEventFilters, normalizeSessionFilters, normalizeSourceSort, normalizeDigestWindow } from '../lib/route.js';
import { pageHead, panel, empty, link } from '../ui/components.js';
import { missingText } from '../lib/perms.js';

function lazy(title, loader, extra = {}) {
  let mod = null;
  const load = () => {
    mod ||= loader().then((m) => m.default, (err) => { mod = null; throw err; });
    return mod;
  };
  return Object.freeze({
    title, skeleton: 'detail', ...extra, load,
    async render(root, ctx) {
      return (await load()).render(root, ctx);
    },
  });
}

export const SCREENS = Object.freeze({
  overview: lazy('Field', () => import('./overview.js'), {
    skeleton: 'field',
    prefetch: (api, r) => { const w = normalizeWindow(r.query.window); api.overview(w); api.node(); api.sessions({ window: w }, '', 200); api.visitGroups(w); },
  }),
  events: lazy('Events', () => import('./events.js'), {
    skeleton: 'list',
    // The pane's `event` (and its origin, `event_node`) update the open
    // screen in place.
    viewIgnore: ['event', 'event_node'],
    prefetch: (api, r) => { api.events(normalizeEventFilters(r.query).filters, '', 50); api.sensors(); api.node(); },
  }),
  event: lazy('Event', () => import('./event.js'), { skeleton: 'story' }),
  sources: lazy('Sources', () => import('./sources.js'), {
    skeleton: 'table',
    prefetch: (api, r) => { api.sources({ window: normalizeWindow(r.query.window), sort: normalizeSourceSort(r.query.sort) }, '', 50); },
  }),
  source: lazy('Source', () => import('./source.js'), { skeleton: 'story' }),
  sensors: lazy('Sensors', () => import('./sensors.js'), { skeleton: 'cards', prefetch: (api) => { api.sensors(); api.overview('24h'); api.node(); } }),
  rules: lazy('Rules', () => import('./rules.js'), { skeleton: 'table', prefetch: (api) => { api.rules(); } }),
  recommendations: lazy('Recommendations', () => import('./recommendations.js'), { skeleton: 'list', viewIgnore: ['open'] }),
  node: lazy('Node', () => import('./node.js'), { skeleton: 'kv', prefetch: (api) => { api.node(); } }),
  investigations: lazy('Cases', () => import('./investigations.js'), {
    skeleton: 'list',
    viewIgnore: ['open'],
    prefetch: (api, r) => { if (!r.query.archived) api.investigations(''); },
  }),
  investigation: lazy('Case', () => import('./investigation.js'), { skeleton: 'story' }),
  // No prefetch: reading the audit trail is itself an audited action, so it
  // is only ever requested when the operator actually opens the page.
  audit: lazy('Audit trail', () => import('./audit.js'), { skeleton: 'table' }),
  fleet: lazy('Fleet', () => import('./fleet.js'), { skeleton: 'table' }),
  fleet_node: lazy('Fleet node', () => import('./fleet-node.js'), { skeleton: 'kv' }),
  // The guide's `t` (the term in focus) scrolls within the open screen.
  guide: lazy('Guide', () => import('./guide.js'), { skeleton: 'guide', viewIgnore: ['t'] }),
  // The visit in the pane beside the list (`open`) changes in place.
  sessions: lazy('Visits', () => import('./sessions.js'), {
    skeleton: 'list',
    viewIgnore: ['open'],
    prefetch: (api, r) => { const f = normalizeSessionFilters(r.query); api.sessions(f, '', 50); api.visitGroups(f.window); },
  }),
  // The story keeps the event side panel's `event` (and `event_node`) in place.
  attack_session: lazy('Visit', () => import('./session.js'), {
    skeleton: 'story', viewIgnore: ['event', 'event_node'],
    prefetch: (api, r) => { api.attackSession(r.params.id); },
  }),
  techniques: lazy('Techniques', () => import('./techniques.js'), {
    skeleton: 'cards',
    viewIgnore: ['f'],
    prefetch: (api, r) => { api.coverage(normalizeWindow(r.query.window)); },
  }),
  decoys: lazy('Decoys', () => import('./decoys.js'), {
    skeleton: 'cards',
    prefetch: (api, r) => { api.decoys(normalizeWindow(r.query.window)); },
  }),
  // The honeytoken in focus (`t`) is marked within the open screen.
  honeytokens: lazy('Planted bait', () => import('./honeytokens.js'), {
    skeleton: 'table',
    viewIgnore: ['t'],
    prefetch: (api, r) => { api.honeytokens(normalizeWindow(r.query.window)); api.decoys(normalizeWindow(r.query.window)); },
  }),
  digest: lazy('Digest', () => import('./digest.js'), {
    skeleton: 'digest',
    prefetch: (api, r) => { api.digest(normalizeDigestWindow(r.query.window)); },
  }),
  campaigns: lazy('Campaigns', () => import('./campaigns.js'), {
    skeleton: 'rows',
    prefetch: (api) => { api.campaigns(); },
  }),
  campaign: lazy('Campaign', () => import('./campaign.js'), {
    skeleton: 'story',
    prefetch: (api, r) => { api.campaign(r.params.id); },
  }),
  // Settings and administration: one screen, a section per route. Every
  // read is uncached and audited where the server audits it, so nothing is
  // prefetched.
  settings: lazy('Settings', () => import('./settings.js'), { skeleton: 'settings' }),
  settings_account: lazy('Account', () => import('./settings.js'), { skeleton: 'settings' }),
  settings_role: lazy('Role', () => import('./settings.js'), { skeleton: 'settings' }),
  // The inbox: per principal and never cached, so nothing is prefetched.
  inbox: lazy('Inbox', () => import('./inbox.js'), { skeleton: 'list', viewIgnore: ['open'] }),
  posture: lazy('Posture', () => import('./posture.js'), {
    skeleton: 'posture',
    prefetch: (api) => { api.posture(); },
  }),
});

export const notFoundScreen = {
  title: 'Not found',
  render(root) {
    mount(root,
      pageHead({ title: 'Page not found' }),
      panel({ body: empty('This address does not match a console page', 'The link may be mistyped, or it points at an id with an invalid format.', link('#/overview', 'Go to the field'), { icon: 'search' }) }));
  },
};

export const forbiddenScreen = {
  title: 'Not permitted',
  render(root, ctx) {
    mount(root,
      pageHead({ title: 'Not permitted' }),
      panel({ body: empty('Your role cannot open this page', `You are signed in as ${ctx.roleName || ctx.role || 'unknown'}. ${missingText(ctx.needed)} Ask someone who manages roles if you need it; your profile lists what your role allows.`, h('a', { href: '#/settings/profile' }, 'See what your role allows'), { icon: 'shield' }) }));
  },
};
