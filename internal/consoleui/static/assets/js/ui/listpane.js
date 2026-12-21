// A list with the chosen row's details beside it: the pattern Sessions set,
// for every screen that needs it. On wide screens a row opens in the pane and
// the URL keeps the choice; on narrower ones a row leads to its own page.
//
// Rows are `li[data-id]` holding one `[data-row-link]`. The screen names the
// query keys in `viewIgnore` (screens/index.js), so a choice updates in place.

import { mount } from '../lib/dom.js';
import { withQuery } from '../lib/route.js';
import { moveIndex, isTypingTarget } from '../lib/keys.js';
import { errorState } from './components.js';

export const WIDE = '(min-width: 72rem)';

// `rows()`     the row elements, in order.
// `pane`       the element beside the list.
// `load(id, signal)` resolves to the pane's content.
// `read(route)` the chosen id in a route, or ''; `write(id)` the query patch
//              that chooses it ('' clears).
// `pageOf(id)` the row's own page, or null when it has none.
// `gone(err)`  content for an id the server no longer has, or null.
// `auto`       open the first row when the address names none.
// `onShow(id, { by })` after a row is chosen: by 'route' | 'auto' | 'keys'.
export function createListPane(ctx, { rows, pane, load, read, write, pageOf = () => null, gone = () => null, auto = true, onShow = () => {}, onKey = () => false }) {
  const media = globalThis.matchMedia?.(WIDE);
  const wide = () => Boolean(media?.matches);
  let route = ctx.route;
  let shown = '';
  let ctl = null;
  let by = 'route';
  const idOf = (li) => li.getAttribute('data-id') || '';
  const linkOf = (li) => li.querySelector('[data-row-link]');
  const first = () => { const li = rows()[0]; return li ? idOf(li) : ''; };
  const beside = (id) => withQuery(route, write(id));
  const target = (id) => (wide() || !pageOf(id) ? beside(id) : pageOf(id));

  const mark = () => {
    for (const li of rows()) {
      const on = Boolean(shown) && idOf(li) === shown;
      li.classList.toggle('is-open', on);
      const a = linkOf(li);
      if (on) a?.setAttribute('aria-current', 'true');
      else a?.removeAttribute('aria-current');
    }
  };

  async function open(id, how) {
    if (!id || id === shown) return;
    shown = id;
    mark();
    onShow(id, { by: how });
    ctl?.abort();
    ctl = new AbortController();
    const { signal } = ctl;
    pane.setAttribute('aria-busy', 'true');
    try {
      const body = await load(id, signal);
      if (signal.aborted || ctx.signal?.aborted) return;
      mount(pane, body);
      pane.scrollTop = 0;
    } catch (err) {
      if (signal.aborted || err?.name === 'AbortError') return;
      mount(pane, (err?.code === 'not_found' && gone(err)) || errorState(err, () => { shown = ''; open(id, how); }));
    } finally {
      if (!signal.aborted) pane.removeAttribute('aria-busy');
    }
  }

  function sync(r) {
    route = r;
    const id = read(r);
    const how = by;
    by = 'route';
    if (id && !wide() && pageOf(id)) { globalThis.location.replace(pageOf(id)); return; }
    if (!wide()) { if (id) open(id, how); return; }
    if (id) open(id, how);
    else if (auto) open(first(), 'auto');
  }

  // Rows change where they lead when the window crosses the breakpoint.
  const refresh = () => { for (const li of rows()) linkOf(li)?.setAttribute('href', target(idOf(li))); };
  const onMedia = () => { refresh(); if (wide()) { const id = read(route) || shown || (auto ? first() : ''); shown = ''; open(id, 'auto'); } };
  media?.addEventListener?.('change', onMedia);

  // Move the choice by `delta` rows. j and k repeat fast, so nothing animates.
  function step(delta) {
    const list = rows();
    const at = list.findIndex((li) => linkOf(li) === globalThis.document.activeElement);
    const now = at >= 0 ? at : list.findIndex((li) => idOf(li) === shown);
    const j = moveIndex(now, delta, list.length);
    if (j < 0) return '';
    const a = linkOf(list[j]);
    a?.focus({ preventScroll: true });
    reveal(list[j]);
    if (wide() && idOf(list[j]) !== shown) { by = 'keys'; globalThis.location.replace(beside(idOf(list[j]))); }
    return idOf(list[j]);
  }
  const onKeydown = (e) => {
    if (e.defaultPrevented || e.metaKey || e.ctrlKey || e.altKey || isTypingTarget(e.target) || globalThis.document.querySelector('dialog[open]') || e.target?.closest?.('.menu')) return;
    if (e.key === 'j' || e.key === 'k') {
      if (!rows().length) return;
      e.preventDefault();
      step(e.key === 'j' ? 1 : -1);
    } else if (e.key === 'o' && shown && pageOf(shown)) {
      e.preventDefault();
      ctx.navigate(pageOf(shown));
    } else if (onKey(e, shown)) e.preventDefault();
  };
  globalThis.document.addEventListener('keydown', onKeydown);

  return {
    wide, target, mark, refresh, sync, step,
    get shown() { return shown; },
    // Choose a row by id, the way a key does (the screen decided which).
    choose(id) {
      const li = rows().find((x) => idOf(x) === id);
      if (!li) return;
      linkOf(li)?.focus({ preventScroll: true });
      reveal(li);
      if (wide() && id !== shown) { by = 'keys'; globalThis.location.replace(beside(id)); }
    },
    // Load the shown row again (its record changed), or forget it.
    reload() { const id = shown; shown = ''; open(id, 'route'); },
    clear() { ctl?.abort(); shown = ''; mark(); },
    cleanup() {
      globalThis.document.removeEventListener('keydown', onKeydown);
      media?.removeEventListener?.('change', onMedia);
      ctl?.abort();
    },
  };
}

// Bring a row into view without moving the page sideways, clear of the bar.
function reveal(li) {
  const r = li.getBoundingClientRect?.();
  if (!r || typeof globalThis.scrollBy !== 'function') return;
  const top = (globalThis.document.querySelector('.shell__top')?.offsetHeight || 0) + 44;
  if (r.top < top) globalThis.scrollBy(0, r.top - top);
  else if (r.bottom > globalThis.innerHeight - 8) globalThis.scrollBy(0, r.bottom - globalThis.innerHeight + 8);
}
