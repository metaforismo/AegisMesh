// "Open case: ..." beside an address that is already being looked into
// (contract r12, `cases` in the lists). The server sends null to a role that
// may not read cases: then nothing is said, which is not "no case".

import { h } from '../lib/dom.js';
import { href, isOpaqueId } from '../lib/route.js';
import { formatCount } from '../lib/format.js';
import { plural } from '../lib/insight.js';
import { icon } from './icons.js';

export function casesOf(res, source) {
  const by = res?.cases;
  if (!by || typeof by !== 'object' || Array.isArray(by) || typeof source !== 'string' || !Object.hasOwn(by, source)) return [];
  return (Array.isArray(by[source]) ? by[source] : []).filter((c) => isOpaqueId(c?.id));
}

const title = (c) => (typeof c.title === 'string' && c.title.trim() ? c.title.trim() : 'untitled');

// For a row: plain text where the row itself is the link (`linked: false`).
export function caseMark(cases, { linked = true } = {}) {
  if (!cases.length) return null;
  const words = [icon('investigations', { size: 'sm' }), cases.length === 1 ? h('span', null, 'Open case: ', h('bdi', null, title(cases[0]).slice(0, 80))) : `In ${plural(cases.length, 'open case')}`];
  return linked && cases.length === 1 ? h('a', { class: 'casemark', href: href('investigations', cases[0].id) }, words) : h('span', { class: 'casemark' }, words);
}

// The same for the page of one address, one line per case.
export function caseLines(cases) {
  if (!cases.length) return null;
  return h('div', { class: 'incase' }, icon('investigations'), h('div', null, cases.slice(0, 3).map((c) => h('p', null, 'Already in the open case ', h('a', { href: href('investigations', c.id) }, h('strong', null, h('bdi', null, title(c)))), `, with ${formatCount(Number(c.events) || 0)} of its events and signals attached.`)),
    cases.length > 3 ? h('p', { class: 'note' }, `And in ${plural(cases.length - 3, 'other open case')}.`) : null));
}
