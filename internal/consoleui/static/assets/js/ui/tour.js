// First-run tour: six short steps over the field and the top bar. It is a
// non-modal popover (nothing behind it is inert, no dark overlay), every
// step names something on screen, Esc or "Skip tour" ends it, and finishing
// or skipping is remembered in this browser. The Guide can start it again.
// All text is interface copy written here.

import { h } from '../lib/dom.js';
import { isApple } from './shell.js';
import { TOUR_KEY, tourStepsFor, tourPlacement } from '../lib/viz.js';

const STEPS = [
  // `avoid`: what the step talks about, which the popover must not cover.
  { target: '.field__plot', avoid: ['.page-head__title', '.page-head__lead'], title: 'This is the field', text: 'Each band is one of your decoys and time runs left to right. Every stroke is a visit, on the decoys it touched. Click one to read its story.' },
  { target: '.field__tools', avoid: ['.field__names'], title: 'Weight, texture, shape', text: 'A heavier line has a higher severity. Dashes read as automated. A yellow diamond called a decoy tool. The key is always here, and so is a table with the same visits.' },
  { target: '.vol', avoid: ['.field__names'], title: 'Choose the hours', text: 'The strip under the lanes counts every event, and in plum what AegisMesh linked. Click a bar to open its events, or drag across it to look closer at those hours.' },
  { target: '.area', avoid: ['#look-title', '.begin'], title: 'Start here', text: 'What visitors did, the most telling first. Each heading opens everyone who did it. The console says what a decoy recorded, not who was behind it.' },
  { target: '[data-area="Visitors"]:not(.tabbar__link), .tabbar__link[data-area="Visitors"]', title: 'Follow a visitor', text: 'Visits, sources and campaigns: one visit step by step, everything from one address, and different sources that took the same steps.' },
  { target: '.top-search', title: 'Jump anywhere', text: () => `Press ${isApple() ? '⌘' : 'Ctrl'} K to search events, sources, visits, rules and the guide. The help button beside it explains every term.` },
];

let active = null;

const store = () => {
  try {
    return globalThis.localStorage || null;
  } catch {
    return null;
  }
};

export function tourDone() {
  try {
    return store()?.getItem(TOUR_KEY) === 'done';
  } catch {
    return true;
  }
}

export function resetTour() {
  try {
    store()?.removeItem(TOUR_KEY);
  } catch {
    // Storage unavailable: the tour simply offers itself again.
  }
}

function finish() {
  try {
    store()?.setItem(TOUR_KEY, 'done');
  } catch {
    // Not remembered; it ends for this page anyway.
  }
  active?.close();
}

export function startTour() {
  if (active) return;
  // The first match that is on screen: the areas are in the top bar on wide
  // windows and in the tab bar on phones.
  const shown = (el) => { const r = el?.getBoundingClientRect?.(); return Boolean(r && r.width > 0 && r.height > 0); };
  const find = (sel) => [...document.querySelectorAll(sel)].find(shown) || null;
  const visible = (sel) => Boolean(find(sel));
  const steps = tourStepsFor(STEPS, visible);
  if (!steps.length) return;
  let i = 0;
  let target = null;
  const title = h('p', { class: 'tour__title', id: 'tour-title', tabindex: '-1' });
  const text = h('p', { class: 'tour__text' });
  const count = h('span', { class: 'tour__count' });
  const back = h('button', { class: ['btn', 'btn--sm', 'btn--ghost'], type: 'button' }, 'Back');
  const next = h('button', { class: ['btn', 'btn--sm', 'btn--primary'], type: 'button' }, 'Next');
  const skip = h('button', { class: ['btn', 'btn--sm', 'btn--ghost', 'tour__skip'], type: 'button' }, 'Skip tour');
  const box = h('div', { class: 'tour', popover: 'manual', role: 'dialog', 'aria-modal': 'false', 'aria-labelledby': 'tour-title' },
    count, title, text, h('div', { class: 'tour__actions' }, skip, h('span', { class: 'spacer' }), back, next));
  document.body.appendChild(box);

  // Placed so it never covers the element it describes nor the step's key
  // content (lib/viz.js tourPlacement), at any width.
  let avoidSel = [];
  const place = () => {
    const r = target.getBoundingClientRect();
    const viewport = { width: document.documentElement.clientWidth, height: window.innerHeight };
    const size = { width: box.offsetWidth || 320, height: box.offsetHeight || 160 };
    const avoid = avoidSel.map((sel) => document.querySelector(sel)?.getBoundingClientRect()).filter((a) => a && a.width && a.height);
    const p = tourPlacement(r, size, viewport, avoid);
    box.style.left = `${p.left}px`;
    box.style.top = `${p.top}px`;
    box.dataset.side = p.side;
  };
  const show = (k) => {
    target?.classList.remove('tour-target');
    i = k;
    const s = steps[i];
    target = find(s.target);
    avoidSel = Array.isArray(s.avoid) ? s.avoid : [];
    target.classList.add('tour-target');
    title.textContent = s.title;
    text.textContent = typeof s.text === 'function' ? s.text() : s.text;
    count.textContent = `${i + 1} of ${steps.length}`;
    back.disabled = i === 0;
    next.textContent = i === steps.length - 1 ? 'Done' : 'Next';
    // One taller than the window is read from its top, where its heading is.
    if (target.getBoundingClientRect().height > window.innerHeight * 0.8) (document.querySelector(avoidSel[0]) || target).scrollIntoView?.({ block: 'start' });
    else target.scrollIntoView?.({ block: 'nearest' });
    // Make room for the popover beneath the target when scrolling can: the
    // page moves up by what is missing, as far as the target stays clear of
    // the top bar and what the step must not cover stays on screen too: the
    // headline is the answer people came for. tourPlacement finds the least
    // covered spot for what is still missing.
    const r0 = target.getBoundingClientRect();
    const topbar = document.querySelector('.shell__top')?.getBoundingClientRect().bottom || 0;
    const need = r0.bottom + 10 + (box.offsetHeight || 200) + 8 - window.innerHeight;
    const highest = Math.min(r0.top, ...avoidSel.map((sel) => document.querySelector(sel)?.getBoundingClientRect()).filter((a) => a && a.height && a.top >= topbar).map((a) => a.top));
    const up = Math.min(need, highest - topbar - 8);
    if (up > 0 && target.closest('.shell__main')) window.scrollBy?.(0, up);
    place();
    title.focus({ preventScroll: true });
  };
  const onKey = (e) => {
    if (e.key === 'Escape') { e.preventDefault(); finish(); }
    // Each step starts on its title: Return there goes on, as on Next.
    if (e.key === 'Enter' && e.target === title) { e.preventDefault(); next.click(); }
  };
  const onResize = () => target && place();
  const onScroll = () => target && place();
  back.addEventListener('click', () => show(Math.max(0, i - 1)));
  next.addEventListener('click', () => (i === steps.length - 1 ? finish() : show(i + 1)));
  skip.addEventListener('click', finish);
  box.addEventListener('keydown', onKey);
  window.addEventListener('resize', onResize);
  window.addEventListener('scroll', onScroll, { passive: true });
  window.addEventListener('hashchange', finish, { once: true });

  active = {
    close() {
      target?.classList.remove('tour-target');
      window.removeEventListener('resize', onResize);
      window.removeEventListener('scroll', onScroll);
      try {
        box.hidePopover?.();
      } catch {
        // Already hidden.
      }
      box.remove();
      active = null;
    },
  };
  box.showPopover?.();
  show(0);
}
