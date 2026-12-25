// Digest: one page to read, forward or print. The title is the day in one
// line; the sheet under it says what visitors did, how the numbers compare
// with the window before, which rules fired, and what is still open. When the
// window before can no longer be read in full, nothing is compared and the
// page says so. Computed when it opens: nothing is scheduled, stored or sent.
//
// The groups are the server's (`visit_groups`), the same it gives the Field,
// so the two always agree. A role that may not read evidence gets the counts
// without the example visits, and then nothing here links to one.

import { h, mount } from '../lib/dom.js';
import { href } from '../lib/route.js';
import { formatCount, formatDateTime, formatMoment } from '../lib/format.js';
import { normalizeDigestWindow, digestFigures, groupTechniques, digestLimits, digestMarkdown, digestCoverage, digestReadings } from '../lib/catalogs.js';
import { capitalize } from '../lib/taxonomy.js';
import { plural } from '../lib/insight.js';
import { compareWords, digestGroups, groupFacts, visitBrief, visitorEvents, previousVisitorEvents } from '../lib/visit.js';
import { coveredWhen, coverageNote, readVisitors, isPartial } from '../lib/coverage.js';
import { sinceDay, reachesPast, unknownNote, memoryNotes } from '../lib/memory.js';
import { digestSummary } from '../lib/summary.js';
import { pageHead, segmented, sevChip, empty, sourceName, toast } from '../ui/components.js';
import { downloadMenu } from '../ui/download-menu.js';
import { openSummary } from '../ui/summary.js';
import { trackGlyph, carryGlyph } from '../ui/track.js';
import { icon } from '../ui/icons.js';
import { organizationText } from '../ui/shell.js';

const WINDOWS = [['24h', '24h'], ['7d', '7d']];
const WINDOW_MS = { '24h': 86400e3, '7d': 7 * 86400e3 };
const WHEN = { '24h': 'in the last 24 hours', '7d': 'in the last 7 days' };
const BEFORE = { '24h': 'the day before', '7d': 'the week before' };
const isCount = (v) => typeof v === 'number' && Number.isFinite(v) && v >= 0;

const section = (id, title, ...body) => h('section', { class: ['digest__section', `digest__section--${id}`], 'aria-labelledby': `dg-${id}` },
  h('h2', { id: `dg-${id}` }, title), ...body);

// The title: the count, and how it compares only where it can be compared.
export function digestTitle(d, w) {
  const cur = visitorEvents(d);
  const { comparable, partial, coverage } = digestCoverage(d);
  if (!isCount(cur)) return 'Event count not reported';
  if (cur === 0) return `No events ${WHEN[w]}`;
  const words = comparable ? compareWords(cur, previousVisitorEvents(d), BEFORE[w]) : '';
  return `${partial && !coverage ? 'At least ' : ''}${plural(cur, 'event')} ${coveredWhen(coverage, WHEN[w])}${words ? `, ${words}` : ''}`;
}

// This window and the one before as two bars on one scale per row.
function compareTable(d, w, comparable) {
  const now = coveredWhen(digestCoverage(d).coverage, w === '7d' ? 'Last 7 days' : 'Last 24 hours').replace(/^./, (x) => x.toUpperCase());
  const head = comparable ? ['', now, w === '7d' ? 'Week before' : 'Day before'] : ['', now];
  return h('table', { class: 'dcompare' },
    h('caption', { class: 'visually-hidden' }, comparable ? 'Totals in this window and the one before' : 'Totals in this window'),
    h('thead', null, h('tr', null, head.map((t, i) => (i ? h('th', { scope: 'col', class: 'num' }, t) : h('td', null))))),
    h('tbody', null, digestFigures(d).map((f) => {
      const max = Math.max(1, f.current || 0, f.previous || 0);
      const bar = (v, cls) => { const b = h('i', { class: cls }); b.style.transform = `scaleX(${((v || 0) / max).toFixed(4)})`; return b; };
      return h('tr', null,
        h('th', { scope: 'row' }, f.label, comparable ? h('span', { class: 'dcompare__bars', 'aria-hidden': 'true' }, bar(f.current, 'is-now'), bar(f.previous, '')) : null),
        h('td', { class: 'num' }, h('strong', null, f.current === null ? '—' : formatCount(f.current))),
        comparable ? h('td', { class: 'num' }, f.previous === null ? '—' : formatCount(f.previous)) : null);
    })));
}

const row = (n, text, to, note) => {
  const body = [h('span', { class: 'change-row__n' }, isCount(n) ? formatCount(n) : '—'), h('span', { class: 'change-row__t' }, text, note ? h('span', { class: 'change-row__note' }, `, ${note}`) : null)];
  return h('li', null, to ? h('a', { class: 'change-row', href: to }, body) : h('span', { class: 'change-row' }, body));
};

// The visits that do not read as automated, each number its own list.
const READ_AS = [['possibly_ai_agent', 'as a possible AI agent'], ['likely_human', 'as a person']];
function otherReadings(d, w, linked) {
  const r = digestReadings(d);
  if (!r) return null;
  const to = (k, text) => (linked ? h('a', { href: href('sessions', { window: w, reading: k }) }, text) : text);
  const read = READ_AS.filter(([k]) => r[k] > 0);
  const parts = [...read.map(([k, words], i) => to(k, `${formatCount(r[k])}${i ? '' : r[k] === 1 ? ' reads' : ' read'} ${words}`)), r.inconclusive > 0 ? to('inconclusive', `${formatCount(r.inconclusive)} ${r.inconclusive === 1 ? 'has' : 'have'} no clear reading`) : null].filter(Boolean);
  return parts.length ? h('p', { class: 'note' }, 'Of the other visits, ', parts.map((x, i) => [i ? (i === parts.length - 1 ? ' and ' : ', ') : null, x]), '.') : null;
}

// What to pass on: planted things that came back first, then who came.
function notable(d, w, comparable, linked, groups) {
  const rows = [];
  const add = (n, one, many, to, note) => { if (isCount(n) && n > 0) rows.push(row(n, n === 1 ? one : many, linked ? to : null, note)); };
  // Each figure that does not cover the whole window says from when it counts.
  const cover = digestCoverage(d).coverage;
  const from = isPartial(cover) ? coveredWhen(cover, '') : '';
  add(d.honeytoken_hits, 'event sent a planted credential back', 'events sent a planted credential back', href('honeytokens', { window: w }), from);
  add(d.agent_canary_hits, 'event followed a planted instruction', 'events followed a planted instruction', href('honeytokens', { window: w }), from);
  add(digestReadings(d)?.likely_automated ?? d.sessions_consistent_with_automation, 'visit reads as automated', 'visits read as automated', digestReadings(d) ? href('sessions', { window: w, reading: 'likely_automated' }) : null, [from, 'a reading, not a verdict'].filter(Boolean).join(', '));
  const { seen: split = null, memory: mem = null } = groups || {};
  if (split?.known && reachesPast(mem, groups.period?.since)) add(split.first, `visitor came for the first time since ${sinceDay(mem.since)}`, `visitors came for the first time since ${sinceDay(mem.since)}`, href('sources', { window: w, seen: 'first_time' }), split.before ? `${formatCount(split.before)} had been here before` : '');
  else if (comparable) add(d.new_sources, `visitor not seen ${BEFORE[w]}`, `visitors not seen ${BEFORE[w]}`, href('sources', { window: w }), isCount(d.returning_sources) && d.returning_sources > 0 ? `${formatCount(d.returning_sources)} came back` : '');
  return rows.length ? [h('ul', { class: 'changes' }, rows), otherReadings(d, w, linked)] : h('p', { class: 'quiet' }, 'No planted credential or instruction came back, and nothing read as automated.');
}

function groupSection(g, w) {
  const groups = (g?.groups || []).filter((x) => x.adds);
  if (!groups.length) return null;
  return section('visitors', 'What visitors did',
    h('ul', { class: 'dgroups' }, groups.map((x) => h('li', { class: 'dgroup' },
      h('h3', { class: 'dgroup__text' }, g.withheld ? x.text : h('a', { href: href('sessions', { window: w, group: x.code }) }, x.text)),
      groupFacts(x, g) ? h('p', { class: 'note' }, groupFacts(x, g)) : null,
      x.examples.length ? h('ul', { class: 'dgroup__visits' }, x.examples.slice(0, 2).map((s) => h('li', { 'data-visit-row': '' }, h('a', { class: 'dgroup__visit', href: href('sessions', s.id) }, trackGlyph(s), h('span', null, sourceName(s.source, { max: 28 }), h('span', { class: 'note' }, visitBrief(s))))))) : null))),
    h('p', { class: 'note' }, [
      groups.length > 1 ? 'Someone who did two of these counts in both.' : '',
      g.period?.note || '',
      unknownNote(g.seen, g.memory),
      g.withheld ? 'Your role shows the counts, not the visits behind them.' : ''].filter(Boolean).join(' ')));
}

function showMarkdown(md) {
  const area = h('textarea', { class: ['textarea', 'digest__md'], rows: 16, readonly: true, spellcheck: 'false', 'aria-label': 'Digest as Markdown', prop: { value: md } });
  const close = h('button', { class: 'btn', type: 'button' }, 'Close');
  const dialog = h('dialog', { class: ['dialog', 'dialog--wide'], 'aria-labelledby': 'md-title' },
    h('div', { class: 'dialog__head' }, h('h2', { id: 'md-title' }, 'Digest as Markdown')),
    h('div', { class: 'dialog__body' },
      h('p', { class: 'muted' }, 'The browser did not allow clipboard access. The text below is selected: copy it with your keyboard.'),
      area),
    h('div', { class: 'dialog__foot' }, close));
  close.addEventListener('click', () => dialog.close());
  dialog.addEventListener('close', () => setTimeout(() => dialog.remove(), 220));
  document.body.appendChild(dialog);
  dialog.showModal();
  area.focus();
  area.select();
}

export default {
  title: 'Digest',
  async render(root, ctx) {
    const w = normalizeDigestWindow(ctx.route.query.window);
    const d = await ctx.api.digest(w, { signal: ctx.signal });
    // The year and the seconds belong in what leaves the console.
    const asOf = formatDateTime(d?.as_of);
    // Whose page this is: the server's digest field (newer servers), else
    // the name from /meta. Plain text, as in the top bar.
    const org = organizationText(d?.organization_name || ctx.meta?.organization_name);
    const end = Date.parse(d?.as_of);
    const since = Number.isFinite(end) ? new Date(end - WINDOW_MS[w]).toISOString().replace(/\.\d+Z$/, 'Z') : '';
    const cover = digestCoverage(d);
    const rules = Array.isArray(d?.top_rules) ? d.top_rules.filter((r) => typeof r?.rule_id === 'string' && r.rule_id).slice(0, 6) : [];
    const techs = cover.comparable ? groupTechniques(d?.new_techniques) : [];
    const quiet = visitorEvents(d) === 0;
    const groups = digestGroups(d);
    const reads = ctx.can?.('evidence.read') ?? true;
    const max = Math.max(1, ...rules.map((r) => Number(r.events) || 0));

    // The copy icon morphs into a check (the same confirmation as every copy
    // button) and a toast says what the clipboard now holds.
    const copyLabel = h('span', null, 'Copy as Markdown');
    const copyBtn = h('button', { class: ['btn', 'copy-md'], type: 'button' }, h('span', { class: 'copy-md__icons', 'aria-hidden': 'true' }, icon('copy', { size: 'sm' }), icon('check', { size: 'sm' })), copyLabel);
    let copyTimer = null;
    copyBtn.addEventListener('click', async () => {
      const md = digestMarkdown(d, { asOfText: asOf, organization: org });
      try {
        await navigator.clipboard.writeText(md);
        copyBtn.classList.add('is-copied');
        copyLabel.textContent = 'Copied';
        toast('ok', 'Digest copied as Markdown.');
        clearTimeout(copyTimer);
        copyTimer = setTimeout(() => { copyBtn.classList.remove('is-copied'); copyLabel.textContent = 'Copy as Markdown'; }, 1600);
      } catch {
        // Clipboard refused (permissions, an unfocused page): show the same
        // Markdown in a read-only field, selected, to copy by hand.
        showMarkdown(md);
      }
    });
    const printBtn = h('button', { class: 'btn', type: 'button' }, 'Print');
    // The short one, for a message. Open cases are named when they can be read.
    const casesP = ctx.can?.('investigations.read') && ctx.api.investigations ? Promise.resolve(ctx.api.investigations('', { signal: ctx.signal })).then((r) => r?.investigations || [], () => []) : Promise.resolve([]);
    const sumBtn = h('button', { class: ['btn', 'btn--primary'], type: 'button' }, 'Short summary');
    sumBtn.addEventListener('click', async () => { const cases = await casesP; openSummary({ compose: (conclusion) => digestSummary(d, { conclusion, cases }) }); });
    printBtn.addEventListener('click', () => globalThis.print?.());

    const oi = d?.open_investigations;
    const limits = digestLimits(d);
    ctx.tools?.(segmented({ label: 'Digest window', options: WINDOWS, value: w, onChange: (x) => ctx.navigate(href('digest', { window: x })) }));
    mount(root,
      pageHead({
        title: digestTitle(d, w),
        lead: [org ? `${org}, as of ${formatMoment(d?.as_of)}.` : `As of ${formatMoment(d?.as_of)}.`, h('span', { class: 'page-head__qual' }, [coverageNote(cover.coverage), cover.comparable || quiet ? '' : cover.why].filter(Boolean).map((t) => ` ${t}`).join(''))],
        actions: [sumBtn, reads ? downloadMenu(ctx, { label: 'Get the addresses', scope: { window: w }, covers: `everyone who came ${WHEN[w]}` }) : null, copyBtn, printBtn],
        about: [
          ['What this is', 'What the decoys recorded in the window. Events are observations, not incidents. More of them is not worse, and fewer is not better.'],
          readVisitors(d?.visitors)?.local.note ? ['Addresses that are not from outside', readVisitors(d.visitors).local.note] : null,
          ...memoryNotes(groups?.memory),
          ['What “not seen” means', 'Absent from the window just before this one, not never seen. A technique is listed when a rule related to it fired; that is not proof it was used.'],
          ...limits.map((l) => [l.label, l.verbatim ? [h('q', null, l.text), ' (server text)'] : l.text]),
          ['From the command line', ['The same digest: ', h('code', null, 'aegismesh digest --since 24h --data-dir ./data --format md'), '. Older evidence: ', h('code', null, 'aegismesh inspect'), '.']],
        ],
      }),
      h('article', { class: 'digest' },
        quiet ? empty('The decoys were left alone', 'Decoys have no legitimate users, so a quiet digest is normal.', null, { art: 'digest' }) : [
          h('div', { class: 'digest__row' },
            section('notable', 'Worth passing on', notable(d || {}, w, cover.comparable, reads, groups)),
            section('compare', cover.comparable ? `Compared with ${BEFORE[w]}` : 'In numbers', compareTable(d, w, cover.comparable))),
          groupSection(groups, w),
          h('div', { class: 'digest__row' },
            section('rules', 'Rules that fired most', rules.length
              ? h('ol', { class: 'digest__rules' }, rules.map((r) => {
                const fill = h('span', { class: 'bar-list__fill' });
                fill.style.transform = `scaleX(${((Number(r.events) || 0) / max).toFixed(4)})`;
                return h('li', { class: 'digest__rule' },
                  h(reads ? 'a' : 'span', { class: 'digest__rulelink', href: reads ? href('events', { rule: r.rule_id, since }) : null }, h('span', { class: 'digest__ruletitle' }, typeof r.title === 'string' && r.title ? capitalize(r.title) : 'Untitled rule'), h('code', null, r.rule_id)),
                  h('strong', { class: 'num' }, formatCount(r.events)),
                  h('span', { class: 'bar-list__track', 'aria-hidden': 'true' }, fill),
                  h('span', { class: 'digest__sev' }, sevChip(r.severity, { none: 'Signal' })));
              }))
              : h('p', { class: 'quiet' }, 'No rule fired.')),
            cover.comparable ? section('techniques', `Techniques not seen ${BEFORE[w]}`, techs.length
              ? [techs.map((g) => h('div', { class: 'digest__techgroup' }, h('h3', null, g.label),
                h('ul', { class: 'techs__quiet' }, g.items.map((x) => h('li', null, h('code', null, x.id), h('a', { href: href('techniques', { f: g.framework, window: w, t: x.id }) }, x.name || x.id)))))),
              h('p', { class: 'note' }, 'Related rules fired; not proof of use.')]
              : h('p', { class: 'quiet' }, 'None.')) : null)],
        section('open', 'Still open', h('ul', { class: ['changes', 'changes--row'] },
          row(oi === null ? null : oi, oi === null ? 'open cases: not available' : oi === 1 ? 'open case' : 'open cases', href('investigations', { status: 'open' })),
          row(d?.dry_run_recommendations, `${d?.dry_run_recommendations === 1 ? 'recommendation' : 'recommendations'} to review`, href('recommendations'), 'proposed, not executed'))),
        // The panel does not print, so paper carries its limits itself.
        h('section', { class: 'digest__paper', 'aria-hidden': 'true' }, h('dl', null, limits.map((l) => [h('dt', null, l.label), h('dd', null, l.text)])))));
    carryGlyph(root);
  },
};
