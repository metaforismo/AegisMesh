// Digest: one page to read, forward or print. The title is the day in one
// line; the sheet under it says what visitors did, how the numbers compare
// with the window before, which rules fired, and what is still open. When the
// window before is no longer held in full, nothing is compared and the page
// says so. Computed when it opens: nothing is scheduled, stored or sent.

import { h, mount } from '../lib/dom.js';
import { href } from '../lib/route.js';
import { formatCount, formatDateTime } from '../lib/format.js';
import { normalizeDigestWindow, digestFigures, groupTechniques, digestLimits, digestMarkdown, digestCoverage } from '../lib/catalogs.js';
import { capitalize } from '../lib/taxonomy.js';
import { plural } from '../lib/insight.js';
import { compareWords, lookGroups, visitBrief } from '../lib/visit.js';
import { pageHead, segmented, sevChip, empty, evidence, toast, SIGNAL_NO_SEVERITY } from '../ui/components.js';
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
  const cur = d?.totals?.events;
  const { comparable, partial } = digestCoverage(d);
  if (!isCount(cur)) return 'Event count not reported';
  if (cur === 0) return `No events ${WHEN[w]}`;
  const words = comparable ? compareWords(cur, d?.previous_totals?.events, BEFORE[w]) : '';
  return `${partial ? 'At least ' : ''}${plural(cur, 'event')} ${WHEN[w]}${words ? `, ${words}` : ''}`;
}

// This window and the one before as two bars on one scale per row.
function compareTable(d, w, comparable) {
  const head = comparable ? ['', w === '7d' ? 'Last 7 days' : 'Last 24 hours', w === '7d' ? 'Week before' : 'Day before'] : ['', w === '7d' ? 'Last 7 days' : 'Last 24 hours'];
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

// What to pass on: planted things that came back first, then who came.
function notable(d, w, comparable) {
  const rows = [];
  const add = (n, one, many, to, note) => { if (isCount(n) && n > 0) rows.push(row(n, n === 1 ? one : many, to, note)); };
  add(d.honeytoken_hits, 'event sent a planted credential back', 'events sent a planted credential back', href('honeytokens', { window: w }));
  add(d.agent_canary_hits, 'event followed an instruction planted in a decoy', 'events followed an instruction planted in a decoy', href('honeytokens', { window: w }));
  add(d.sessions_consistent_with_automation, 'session reads as automated', 'sessions read as automated', href('sessions', { window: w }), 'a reading, not a verdict');
  if (comparable) add(d.new_sources, `source not seen ${BEFORE[w]}`, `sources not seen ${BEFORE[w]}`, href('sources', { window: w }), isCount(d.returning_sources) && d.returning_sources > 0 ? `${formatCount(d.returning_sources)} came back` : '');
  return rows.length ? h('ul', { class: 'changes' }, rows) : h('p', { class: 'quiet' }, 'No planted credential or instruction came back, and nothing read as automated.');
}

function groupSection(groups, read, matched) {
  if (!groups.length) return null;
  return section('visitors', 'What visitors did',
    h('ul', { class: 'dgroups' }, groups.map((g) => h('li', { class: 'dgroup' },
      h('p', { class: 'dgroup__text' }, g.text, '.'),
      h('ul', { class: 'dgroup__visits' }, g.visits.map((s) => h('li', { 'data-visit-row': '' }, h('a', { class: 'dgroup__visit', href: href('sessions', s.id) }, trackGlyph(s), h('span', null, evidence(s.source, { max: 28 }), h('span', { class: 'note' }, visitBrief(s)))))))))),
    read < matched ? h('p', { class: 'note' }, `Counted in the newest ${formatCount(read)} of ${formatCount(matched)} visits.`) : null);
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
    const [d, vis] = await Promise.all([
      ctx.api.digest(w, { signal: ctx.signal }),
      ctx.api.sessions ? ctx.api.sessions(w, '', '', 200, { signal: ctx.signal }).catch(() => null) : null,
    ]);
    const asOf = formatDateTime(d?.as_of);
    // Whose page this is: the server's digest field (newer servers), else
    // the name from /meta. Plain text, as in the top bar.
    const org = organizationText(d?.organization_name || ctx.meta?.organization_name);
    const end = Date.parse(d?.as_of);
    const since = Number.isFinite(end) ? new Date(end - WINDOW_MS[w]).toISOString().replace(/\.\d+Z$/, 'Z') : '';
    const cover = digestCoverage(d);
    const rules = Array.isArray(d?.top_rules) ? d.top_rules.filter((r) => typeof r?.rule_id === 'string' && r.rule_id).slice(0, 6) : [];
    const techs = cover.comparable ? groupTechniques(d?.new_techniques) : [];
    const quiet = d?.totals?.events === 0;
    const sessions = Array.isArray(vis?.sessions) ? vis.sessions : [];
    const titles = Object.fromEntries((d?.top_rules || []).filter((r) => typeof r?.rule_id === 'string').map((r) => [r.rule_id, r]));
    const groups = lookGroups(sessions, { titles, groups: 4, first: 2, rest: 2 });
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
    const printBtn = h('button', { class: ['btn', 'btn--primary'], type: 'button' }, 'Print');
    printBtn.addEventListener('click', () => globalThis.print?.());

    const oi = d?.open_investigations;
    const limits = digestLimits(d);
    ctx.tools?.(segmented({ label: 'Digest window', options: WINDOWS, value: w, onChange: (x) => ctx.navigate(href('digest', { window: x })) }));
    mount(root,
      pageHead({
        title: digestTitle(d, w),
        lead: [org ? `${org}, as of ${asOf}.` : `As of ${asOf}.`, cover.comparable || quiet ? null : h('span', { class: 'page-head__qual' }, ` ${cover.why}`)],
        actions: [copyBtn, printBtn],
        about: [
          ['What this is', 'What the decoys recorded in the window. Events are observations, not incidents. More of them is not worse, and fewer is not better.'],
          ['What “not seen” means', 'Absent from the window just before this one, not never seen. A technique is listed when a rule related to it fired; that is not proof it was used.'],
          ...limits.map((l) => [l.label, l.verbatim ? [h('q', null, l.text), ' (server text)'] : l.text]),
          ['From the command line', ['The same digest: ', h('code', null, 'aegismesh digest --since 24h --data-dir ./data --format md'), '. Older evidence: ', h('code', null, 'aegismesh inspect'), '.']],
        ],
      }),
      h('article', { class: 'digest' },
        quiet ? empty('The decoys were left alone', 'Decoys have no legitimate users, so a quiet digest is normal.', null, { art: 'digest' }) : [
          h('div', { class: 'digest__row' },
            section('notable', 'Worth passing on', notable(d || {}, w, cover.comparable)),
            section('compare', cover.comparable ? `Compared with ${BEFORE[w]}` : 'In numbers', compareTable(d, w, cover.comparable))),
          groupSection(groups, sessions.length, Number(vis?.total_matched) || sessions.length),
          h('div', { class: 'digest__row' },
            section('rules', 'Rules that fired most', rules.length
              ? h('ol', { class: 'digest__rules' }, rules.map((r) => {
                const fill = h('span', { class: 'bar-list__fill' });
                fill.style.transform = `scaleX(${((Number(r.events) || 0) / max).toFixed(4)})`;
                return h('li', { class: 'digest__rule' },
                  h('a', { class: 'digest__rulelink', href: href('events', { rule: r.rule_id, since }) }, h('span', { class: 'digest__ruletitle' }, typeof r.title === 'string' && r.title ? capitalize(r.title) : 'Untitled rule'), h('code', null, r.rule_id)),
                  h('strong', { class: 'num' }, formatCount(r.events)),
                  h('span', { class: 'bar-list__track', 'aria-hidden': 'true' }, fill),
                  h('span', { class: 'digest__sev' }, sevChip(r.severity, SIGNAL_NO_SEVERITY)));
              }))
              : h('p', { class: 'quiet' }, 'No rule fired.')),
            cover.comparable ? section('techniques', `Techniques not seen ${BEFORE[w]}`, techs.length
              ? [techs.map((g) => h('div', { class: 'digest__techgroup' }, h('h3', null, g.label),
                h('ul', { class: 'techs__quiet' }, g.items.map((x) => h('li', null, h('code', null, x.id), h('a', { href: href('techniques', { f: g.framework, window: w, t: x.id }) }, x.name || x.id)))))),
              h('p', { class: 'note' }, 'Related rules fired; not proof of use.')]
              : h('p', { class: 'quiet' }, 'None.')) : null)],
        section('open', 'Still open', h('ul', { class: ['changes', 'changes--row'] },
          row(oi === null ? null : oi, oi === null ? 'open investigations: not available' : oi === 1 ? 'open investigation' : 'open investigations', href('investigations', { status: 'open' })),
          row(d?.dry_run_recommendations, `${d?.dry_run_recommendations === 1 ? 'recommendation' : 'recommendations'} to review`, href('recommendations'), 'proposed, not executed'))),
        // The panel does not print, so paper carries its limits itself.
        h('section', { class: 'digest__paper', 'aria-hidden': 'true' }, h('dl', null, limits.map((l) => [h('dt', null, l.label), h('dd', null, l.text)])))));
    carryGlyph(root);
  },
};
