// Events as a log: one line each, under the day they fell on. Time, the
// shape of what it was, what the decoy recorded (evidence), which decoy, who,
// and how severe. The whole line opens the event.
//
// Rows are keyed by eventKey (id plus origin): ids are unique only within an
// origin. The log can grow at either end and lose its oldest rows without
// being rebuilt, which live mode needs.

import { h } from '../lib/dom.js';
import { href, isEventId } from '../lib/route.js';
import { classificationMeta, isSeverity } from '../lib/taxonomy.js';
import { dayKey, dayLabel, formatClock, formatDateTime, zoneLabel } from '../lib/format.js';
import { describeOrigin, eventKey, originQuery, originVisible } from '../lib/origin.js';
import { evidence, sourceName, eventSummary, glyph, sevChip } from './components.js';
import { icon } from './icons.js';
import { tellingClause } from '../lib/visit.js';
import { ruleChips, syntheticChip } from '../screens/shared.js';

export const eventPage = (ev) => (originQuery(ev).node ? href('events', ev.id, originQuery(ev)) : href('events', ev.id));

// A pointer shortcut to "only this": out of the tab order, because the open
// event offers the same filters as links.
const funnel = (target, what) => (target ? h('a', { class: 'cell-filter', href: target, tabindex: '-1', 'aria-label': `Show only this ${what}`, title: `Show only this ${what}` }, icon('filter')) : null);

// `hrefOf(ev)` where a row leads; `origin` true/false/'auto' (say which node
// saw it when any row was forwarded); `source: false` on a page about one
// source; `extra(ev)` a trailing control; `onMix(all)` whether every row is
// seeded demo data, so the page can say it once instead of on every row.
export function eventLog(events, { hrefOf = eventPage, label = 'Events, newest first', origin = 'auto', source = true, filterHref = null, extra = null, onMix = null, days = true } = {}) {
  const withOrigin = origin === 'auto' ? originVisible({ events }) : Boolean(origin);
  const el = h('ol', { class: ['log', source ? '' : 'log--one', extra ? 'log--extra' : ''], 'aria-label': label });
  const keys = [];
  const byKey = new Map();
  let seeded = 0;

  const rowEl = (ev, isNew) => {
    const key = eventKey(ev);
    const cls = classificationMeta(ev.classification);
    const o = withOrigin ? describeOrigin(ev.node) : null;
    const summary = eventSummary(ev, { max: 180 });
    // A severe event says why in words: its request line often looks like
    // any other. The rule chips beside it carry the ids.
    const why = ev.severity === 'critical' || ev.severity === 'high' ? tellingClause(ev.rule_ids) : '';
    const text = why ? [h('strong', { class: 'lrow__why' }, why), ' ', summary] : summary;
    const linked = isEventId(ev.id);
    if (ev.synthetic === true) seeded++;
    const li = h('li', { class: ['lrow', isNew ? 'is-new' : ''], 'data-id': linked ? key : null },
      h('time', { class: 'lrow__t', datetime: ev.time, title: formatDateTime(ev.time) }, formatClock(ev.time)),
      h('span', { class: 'lrow__cls', title: cls.label }, glyph(ev.classification), h('span', { class: 'visually-hidden' }, cls.label)),
      h('span', { class: 'lrow__what' },
        linked ? h('a', { class: 'lrow__open', href: hrefOf(ev), 'data-row-link': '' }, text) : text,
        ev.synthetic === true ? syntheticChip() : null),
      h('span', { class: 'lrow__sensor' }, h('code', null, ev.sensor?.id || '—'),
        o && !o.local ? h('span', { class: 'lrow__node', title: `Forwarded by ${o.name}` }, icon('fleet', { size: 'xs' }), h('span', { class: 'lrow__node-name' }, `on ${o.name}`)) : null,
        funnel(filterHref?.('sensor', ev.sensor?.id), 'decoy')),
      source ? h('span', { class: 'lrow__src' }, ev.source ? sourceName(ev.source, { max: 40, brief: true }) : h('span', { class: 'muted' }, 'no source'), ev.source ? funnel(filterHref?.('source', ev.source), 'source') : null) : null,
      h('span', { class: 'lrow__rules' }, (ev.rule_ids || []).length ? ruleChips(ev.rule_ids, undefined, { max: 2 }) : null),
      // Most events carry no finding: the column stays empty for them, so the
      // ones that do stand out.
      h('span', { class: 'lrow__sev' }, isSeverity(ev.severity) ? sevChip(ev.severity) : h('span', { class: 'visually-hidden' }, 'No finding')),
      extra ? h('span', { class: 'lrow__extra' }, extra(ev)) : null);
    li.logDay = dayKey(ev.time);
    if (linked) byKey.set(key, li);
    return li;
  };
  const dayEl = (day, time) => {
    const li = h('li', { class: 'log__day' }, dayLabel(time), h('span', null, zoneLabel(new Date(Date.parse(time) || 0))));
    li.logDay = day;
    return li;
  };
  const isRow = (n) => Boolean(n) && !/\blog__day\b/.test(n.getAttribute('class') || '');
  const mix = () => {
    const all = keys.length > 0 && seeded === keys.length;
    el.classList?.toggle('log--seeded', all);
    onMix?.(all);
  };

  function append(list) {
    for (const ev of list) {
      const li = rowEl(ev, false);
      const last = el.childNodes[el.childNodes.length - 1];
      if (days && li.logDay && last?.logDay !== li.logDay) el.appendChild(dayEl(li.logDay, ev.time));
      el.appendChild(li);
      keys.push(eventKey(ev));
    }
    mix();
  }
  append(events);

  return {
    el, append,
    get ids() { return keys; },
    get size() { return keys.length; },
    rows: () => keys.map((k) => byKey.get(k)).filter(Boolean),
    row: (key) => byKey.get(key),
    // events: newest first. Only the first `highlight` rows get the wash.
    prepend(list, { highlight = 20 } = {}) {
      [...list].reverse().forEach((ev, i, all) => {
        const li = rowEl(ev, all.length - 1 - i < highlight);
        const head = el.firstChild;
        if (days && li.logDay && head?.logDay !== li.logDay) {
          el.insertBefore(li, head);
          el.insertBefore(dayEl(li.logDay, ev.time), li);
        } else el.insertBefore(li, days && head && !isRow(head) ? head.nextSibling : head);
        keys.unshift(eventKey(ev));
      });
      mix();
    },
    // Drop rows beyond `max` from the bottom; returns how many were dropped.
    trim(max) {
      let dropped = 0;
      while (keys.length > max) {
        const key = keys.pop();
        byKey.get(key)?.remove();
        byKey.delete(key);
        dropped++;
      }
      for (let last = el.lastChild; last && !isRow(last); last = el.lastChild) last.remove();
      return dropped;
    },
  };
}
