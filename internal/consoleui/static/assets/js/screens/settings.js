// Settings: you, the people with access, and the server. Ten pages; a page
// may hold several sections, and every section keeps the address it always
// had (lib/settings.js, PAGES), so old links open the right page at the
// right place. On phones the index is the list and each page its own view.
//
// Showing or hiding administration is a convenience. The server decides
// every request; a 403 or an older server's 404 is answered in place, and a
// 401 ends the session through the API client like everywhere else.

import { h, mount } from '../lib/dom.js';
import { ApiError, describeError } from '../lib/api.js';
import { isMissingEndpoint } from '../lib/insight.js';
import { isAdminSection, sectionMeta, visibleSections, visiblePages, pageOf } from '../lib/settings.js';
import { pageHead, panel, failureState } from '../ui/components.js';
import { icon } from '../ui/icons.js';
import { olderServerState, notPermittedState } from '../ui/settings-kit.js';
import { SECTION_PERMS, principalRoleName } from '../lib/perms.js';

function navigation(pages, current, section, { index, note }) {
  const groups = [...new Set(pages.map((p) => p.group))];
  return h('nav', { class: 'settings__nav', 'aria-label': 'Settings' },
    groups.map((g) => {
      const id = `snav-${g.toLowerCase()}`;
      return h('div', { class: 'settings-nav__group' },
        h('p', { class: 'settings-nav__label', id }, g),
        h('ul', { class: 'settings-nav__list', 'aria-labelledby': id }, pages.filter((p) => p.group === g).map((p) => {
          const here = p.id === current.id;
          return h('li', null,
            h('a', { class: 'settings-nav__link', href: `#/settings/${p.sections[0]}`, 'aria-current': here ? (p.sections[0] === section ? 'page' : 'true') : null },
              h('span', { class: 'settings-nav__text' },
                h('span', { class: 'settings-nav__name' }, p.label),
                index ? h('span', { class: 'settings-nav__hint' }, p.hint) : null),
              icon('chevron-right', { size: 'sm', className: 'settings-nav__go' })),
            // The sections of the page you are on, by their own addresses.
            here && p.sections.length > 1 && !index ? h('ul', { class: 'settings-nav__sub' }, p.sections.map((s) => h('li', null,
              h('a', { class: 'settings-nav__in', href: `#/settings/${s}`, 'aria-current': s === section ? 'page' : null }, sectionMeta(s).label)))) : null);
        })));
    }),
    note ? h('p', { class: 'settings-nav__note' }, note) : null);
}

export default {
  title: 'Settings',
  async render(root, ctx) {
    const route = ctx.route;
    const accountId = route.name === 'settings_account' ? route.params.id : '';
    const roleId = route.name === 'settings_role' ? route.params.id : '';
    const requested = accountId ? 'accounts' : roleId ? 'roles' : (route.params.section || '');
    const index = !requested;
    const section = requested || 'profile';
    const detail = Boolean(accountId || roleId);
    const role = ctx.session?.principal?.role || '';

    // Who is signed in, and what the server lets them do.
    let me = null;
    let meMissing = false;
    let meError = null;
    try {
      me = await ctx.api.me({ signal: ctx.signal });
    } catch (err) {
      if (err?.name === 'AbortError' || (err instanceof ApiError && err.status === 401)) throw err;
      if (isMissingEndpoint(err)) meMissing = true;
      else meError = err;
    }
    // Pages appear by permission (round 6) or, on an older server, by the
    // built-in role's fixed set; both come from ctx.can.
    // A server without /me (older than accounts) offers no administration.
    const vis = meMissing ? visibleSections(null) : visibleSections(me, ctx.can);
    const pages = visiblePages(vis);
    const page = pages.find((p) => p.sections.includes(section)) || { ...pageOf(section), sections: [section] };
    const cleanups = [];
    const roleName = principalRoleName(role, me?.role_name);
    // `shared`: what several sections of one page read once.
    const base = { ctx, me, meMissing, meError, role, roleName, accountId, roleId, cleanups, index, shared: {} };

    const renderSection = async (id) => {
      const view = { ...base, section: id };
      let body;
      if (isAdminSection(id)) {
        const needs = SECTION_PERMS[id] || '';
        if (meMissing) body = olderServerState();
        else if (needs && !ctx.can(needs)) body = notPermittedState(roleName, `${sectionMeta(id).label.toLowerCase()}`, needs);
        else body = await (await import('./settings-admin.js')).default.render(id, view);
      } else body = await (await import('./settings-account.js')).default.render(id, view);
      return { id, view, body };
    };
    // The section asked for decides whether the page can draw; the others
    // on it answer for themselves. A detail page, or a server that has none
    // of this, shows its one section only.
    const ids = detail || meMissing ? [section] : page.sections;
    const parts = await Promise.all(ids.map((id) => (id === section ? renderSection(id) : renderSection(id).catch((err) => {
      if (err?.name === 'AbortError' || (err instanceof ApiError && err.status === 401)) throw err;
      return { id, view: {}, body: panel({ title: sectionMeta(id).label, body: failureState({ ...describeError(err), retry: true, actions: [] }, () => ctx.rerender()) }) };
    }))));
    if (ctx.signal?.aborted) {
      for (const fn of cleanups) fn();
      return null;
    }

    const asked = parts.find((p) => p.id === section);
    const label = asked.view.detailName || sectionMeta(section).label;
    const about = parts.flatMap((p) => p.view.about || []);
    if (!index) ctx.setTitle?.(label);

    mount(root,
      pageHead({
        title: asked.view.detailName || parts[0].view.title || page.label,
        crumbs: detail ? [['Settings', '#/settings'], [page.label, `#/settings/${section}`], [label]] : index ? null : [['Settings', '#/settings'], [page.label]],
        lead: asked.view.detailName ? asked.view.lead : parts[0].view.lead,
        about: about.length ? about : null,
      }),
      h('div', { class: ['settings', index ? 'settings--index' : 'settings--detail'] },
        navigation(pages, page, section, { index, note: meMissing ? 'Administration appears here when the server provides it.' : '' }),
        h('div', { class: 'settings__detail' }, parts.map((p) => h('div', { class: 'settings__section', id: `set-${p.id}`, tabindex: '-1' }, p.body)))));

    const target = section !== ids[0] ? parts.findIndex((p) => p.id === section) : -1;
    return {
      cleanup: () => { for (const fn of cleanups) fn(); },
      mounted: () => { if (target > 0) root.querySelector?.(`#set-${section}`)?.scrollIntoView?.({ block: 'start' }); },
    };
  },
};
