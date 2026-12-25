// Files to take away: the addresses of a scope (a list, CSV, STIX), its
// events for a SIEM, and a report. Every panel says what the file will hold
// and what is left out before it is asked for, and what was left out after.
// The server enforces the permissions and audits each download; a role
// without them sees why, instead of buttons that fail.

import { h, mount } from '../lib/dom.js';
import { saveResponse, exclusionWords } from '../lib/download.js';
import { describeError } from '../lib/api.js';
import { formatCount, formatMoment } from '../lib/format.js';
import { plural } from '../lib/insight.js';
import { scopeMeta } from '../lib/address.js';
import { readPlan, addressPlan, eventPlan, sizeText, whyNot } from '../lib/exportplan.js';
import { toast } from './components.js';
import { choices } from './settings-kit.js';
import { icon } from './icons.js';
import { EVENT_FORMATS } from '../lib/catalogs.js';

const FORMATS = [
  ['txt', 'Address list', 'One address per line, to search your logs for or to review as a blocklist. AegisMesh never applies it'],
  ['csv', 'CSV', 'One row per address: first and last seen within what this file covers, and what was seen'],
  ['stix', 'STIX 2.1', 'Low-confidence indicators (15 of 100) with evidence notes'],
];

const WINDOW_WORDS = { '1h': 'the last hour', '24h': 'the last 24 hours', '7d': 'the last 7 days' };
let seq = 0;

// What was saved, from the counts the server sent with the file.
export function savedText(facts, kind) {
  const list = ['txt', 'csv', 'stix'].includes(kind);
  const parts = [`Saved ${facts.name}${list && facts.indicators !== null ? `, ${plural(facts.indicators, 'address', 'addresses')}` : ''}.`];
  if (facts.excludedSources) parts.push(`Left out: ${exclusionWords(facts.excludedReasons) || plural(facts.excludedSources, 'address', 'addresses')}.`);
  if (facts.skippedSources) parts.push(`${plural(facts.skippedSources, 'source')} without an IP address ${facts.skippedSources === 1 ? 'was' : 'were'} skipped.`);
  if (facts.caseUnavailable) parts.push(`${plural(facts.caseUnavailable, 'attached event')} could not be read and ${facts.caseUnavailable === 1 ? 'is' : 'are'} missing.`);
  if (list && facts.undecided) parts.push(`${formatCount(facts.undecided)} more could not be judged by the filter and ${facts.undecided === 1 ? 'is' : 'are'} missing.`);
  if (facts.complete === false) parts.push(`It is not complete: ${facts.coversSince ? `it starts ${formatMoment(facts.coversSince)}` : 'older evidence is out of reach'}.`);
  else if (facts.complete === null && facts.truncated) parts.push(`It covers the newest ${formatCount(facts.scanned)} events.`);
  return parts.join(' ');
}

// scope: exactly one of { session | source | campaign | investigation |
// window }. `covers` completes "the addresses of …". `source` when the scope
// is one source.
//
// A window can be narrowed by `filters` (severity, reading, rule, group).
// What they find are visits, so there are two things to take: those visits,
// or everything their visitors did. The panel asks which, and never calls one
// the other. `found` names the first in the page's words; `coversAll` is for
// a server that can only do the whole window.
export function downloadActions(ctx, { scope, filters = null, report = null, covers = 'this visit', coversAll = covers, source = '', found = 'The visits that match' }) {
  const canReport = Boolean(report) && ctx.can('reports.download');
  const canExport = ctx.can('evidence.export');
  if (!canReport && !canExport) {
    return h('p', { class: ['muted', 'downloads__none'] }, icon('info', { size: 'sm' }), ' Your role cannot download files. Each download is a recorded read of the evidence, so it needs its own permission.');
  }
  let include = filters ? 'visits' : '';
  // From a server that knows one reading of a filter only, or no filter.
  let single = false;
  let whole = false;
  const scopeOf = () => (whole ? { ...scope } : { ...scope, ...filters, ...(include === 'visitors' ? { include } : {}) });
  // One plan per choice, asked once.
  const plans = new Map();
  const status = h('div', { class: ['downloads__status', 'muted'], role: 'status' });
  const say = (text, again = null) => {
    const btn = again ? h('button', { class: ['btn', 'btn--sm'], type: 'button' }, 'Try again') : null;
    btn?.addEventListener('click', again);
    mount(status, h('p', null, text), btn);
  };
  const run = async (btn, fetcher, kind, label) => {
    btn.disabled = true;
    say(`Preparing ${label}…`);
    // What is chosen now, whatever is chosen while the file is made.
    const asked = scopeOf();
    const planned = plans.get(include);
    try {
      const res = await fetcher(asked);
      const plan = await planned?.catch(() => null);
      const facts = await saveResponse(res, kind, (plan?.addresses.files.get(kind) || plan?.events.files.get(kind))?.name);
      say(savedText(facts, kind));
      toast('ok', `Saved ${facts.name}. The download was recorded in the audit trail.`);
    } catch (err) {
      const busy = err?.code === 'too_many_requests' || (err?.status === 503 && err.retryAfter > 0);
      say(err?.status === 404 ? 'It is no longer held in memory, so no file could be made.'
        : err?.status === 400 ? 'This server cannot make a file for this selection. A newer one can.'
          : err?.status === 413 || err?.status === 503 && !err.retryAfter ? (kind === 'stix' ? 'It does not fit in one STIX file, so nothing was saved. The address list and the CSV hold the same addresses.' : 'It does not fit in one file, so nothing was saved. Choose a shorter window, or filter the visits first.')
            : busy ? `Nothing was saved. ${describeError(err).detail}` : `Could not prepare ${label}. ${describeError(err).detail}`,
      busy ? () => run(btn, fetcher, kind, label) : null);
    } finally {
      btn.disabled = false;
    }
  };
  const button = (label, onClick, hint) => {
    const size = h('span', { class: 'downloads__size' });
    const b = h('button', { class: ['btn', 'btn--sm'], type: 'button', title: hint || null }, icon('download', { size: 'sm' }), label, size);
    b.addEventListener('click', () => onClick(b));
    return { b, size, label };
  };
  const group = (title, note, buttons) => {
    const facts = h('p', { class: 'downloads__facts' });
    const refused = h('p', { class: ['muted', 'downloads__note'] });
    const held = h('p', { class: ['muted', 'downloads__note'] }, note);
    return { el: h('div', { class: 'downloads__group' }, h('p', { class: 'downloads__title' }, title), facts, held, h('div', { class: 'btn-row' }, buttons.map((x) => x[1].b)), refused), facts, held, refused, buttons };
  };
  const own = scopeMeta(source);
  // What is left out is said by rule until the server has counted it.
  const LEFT_OUT = ' Those of this machine and of private networks are left out: blocking them would hit you.';
  const addressNote = (who, counted = false) => `${filters && !whole ? '' : `The public addresses of ${who}. `}Contact with a decoy is a weak sign: 15 of 100 in the file.${counted ? '' : LEFT_OUT}`;
  const eventNote = (who) => `${filters && !whole ? '' : `Every recorded event of ${who}. `}You import the file: AegisMesh sends nothing.`;
  const addresses = canExport && !own ? group('Addresses', addressNote(covers),
    FORMATS.map(([fmt, label, hint]) => [fmt, button(label, (b) => run(b, (asked) => ctx.api.exportIndicators(asked, fmt), fmt, `the ${label.toLowerCase().replace('csv', 'CSV').replace('stix', 'STIX')} file`), hint)])) : null;
  // Older servers without the route answer 404, which the status line says.
  const events = canExport && ctx.api.exportEvents ? group('Events, for a SIEM', eventNote(covers),
    EVENT_FORMATS.map((f) => [f.format, button(f.label, (b) => run(b, (asked) => ctx.api.exportEvents(asked, f.format), f.format, `the ${f.label} file`), f.hint)])) : null;

  // What each file would hold: counted by the server, which takes a moment,
  // so the buttons are there first and the numbers join them.
  const fill = (g, text, files, plan) => {
    if (!g) return;
    mount(g.facts, text);
    const no = [];
    for (const [fmt, x] of g.buttons) {
      const f = files.get(fmt);
      mount(x.size, f?.fits ? sizeText(f) : '');
      x.b.disabled = f ? !f.fits : false;
      if (f && !f.fits) no.push(`${x.label}: ${whyNot(f, plan)}`);
    }
    mount(g.refused, no.join(' '));
  };
  let visible = false;
  const count = () => {
    if (!visible || !canExport || !ctx.api.exportPlan) return;
    const key = include;
    // Until it is counted, nothing of the other choice stays on the buttons.
    for (const g of [addresses, events]) fill(g, 'Counting…', new Map(), null);
    if (!plans.has(key)) {
      const p = ctx.api.exportPlan(scopeOf(), { signal: ctx.signal }).then((raw) => { const plan = readPlan(raw); if (!plan) throw new Error('no plan'); return plan; });
      // One that failed is asked again when the choice is made again.
      p.catch(() => plans.delete(key));
      plans.set(key, p);
    }
    plans.get(key).then((plan) => {
      if (key !== include) return;
      if (filters && !plan.include) { single = true; paintChoice(); }
      mount(named, plan.include && plan.scope ? `The files describe themselves as “${plan.scope}”.` : '');
      fill(addresses, addressPlan(plan), plan.addresses.files, plan);
      if (addresses) mount(addresses.held, addressNote(covers, true));
      fill(events, eventPlan(plan), plan.events.files, plan);
    }).catch((err) => {
      if (err?.name === 'AbortError' || key !== include) return;
      for (const g of [addresses, events]) if (g) mount(g.facts, err?.code === 'too_many_requests' ? 'What the files hold was not counted: the console is busy.' : '');
      // An older server has no plan and knows no filters: the files are
      // then those of the whole window, and the panel says so.
      if (err?.status === 404 && filters) {
        whole = true;
        paintChoice();
        if (addresses) mount(addresses.held, addressNote(coversAll));
        if (events) mount(events.held, eventNote(coversAll));
      }
    });
  };

  // Which of the two a filter means. An older server knows the first only,
  // and one without filters neither: then the panel says so.
  const named = h('p', { class: ['muted', 'downloads__note'] });
  const pick = filters && canExport ? choices({
    legend: 'What to take', name: `include-${++seq}`, value: include,
    options: [['visits', found, 'Those visits from start to end, and nothing from the same visitors’ other visits.'], ['visitors', 'Everything these visitors did', `All their visits in ${WINDOW_WORDS[scope.window] || 'this time'}, also the ones that do not match.`]],
    onChange: (v) => { include = v; mount(status); mount(named); count(); },
  }) : null;
  const choice = pick ? h('div', { class: 'downloads__choice' }, pick.el, named) : null;
  function paintChoice() {
    if (!choice) return;
    include = 'visits';
    mount(choice, whole ? null : h('p', { class: 'downloads__note' }, `${found}, and nothing from the same visitors’ other visits. This server cannot give everything they did.`));
  }

  const el = h('div', { class: 'downloads' }, choice,
    canReport ? group('Report', 'Markdown, with every step or note. Long: for the record, not for a message.', [['report', button('Full report', (b) => run(b, report, 'report', 'the report'))]]).el : null,
    canExport && own ? h('div', { class: 'downloads__group' }, h('p', { class: 'downloads__title' }, 'Addresses'), h('p', { class: ['muted', 'downloads__note'] }, `There is no address to list: ${own.key === 'loopback' ? 'this one is the machine’s own' : 'this one is not on the internet'}, and blocking it would hit you.`)) : null,
    addresses?.el, events?.el,
    canExport ? null : h('p', { class: ['muted', 'downloads__note'] }, 'Address and event files need the export permission, which your role does not include.'),
    status);
  // Counted when the panel can be seen, not for everybody who opens the page.
  if (globalThis.IntersectionObserver) {
    const io = new IntersectionObserver((seen) => { if (seen.some((e) => e.isIntersecting)) { io.disconnect(); visible = true; count(); } });
    io.observe(el);
    ctx.signal?.addEventListener('abort', () => io.disconnect(), { once: true });
  } else { visible = true; count(); }
  return el;
}
