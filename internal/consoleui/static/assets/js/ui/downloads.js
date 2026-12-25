// Files to take away: the addresses of a scope (a list, CSV, STIX), its
// events for a SIEM, and a report. Every panel says what the file will hold
// and what is left out before it is asked for, and what was left out after.
// The server enforces the permissions and audits each download; a role
// without them sees why, instead of buttons that fail.

import { h } from '../lib/dom.js';
import { saveResponse, exclusionWords } from '../lib/download.js';
import { describeError } from '../lib/api.js';
import { formatCount } from '../lib/format.js';
import { plural } from '../lib/insight.js';
import { scopeMeta } from '../lib/address.js';
import { toast } from './components.js';
import { icon } from './icons.js';
import { EVENT_FORMATS } from '../lib/catalogs.js';

const FORMATS = [
  ['txt', 'Address list', 'One address per line, to search your logs for or to review as a blocklist. AegisMesh never applies it'],
  ['csv', 'CSV', 'One row per address, with when and what was seen'],
  ['stix', 'STIX 2.1', 'Low-confidence indicators (15 of 100) with evidence notes'],
];

// What was saved, from the counts the server sent with the file.
export function savedText(facts, kind) {
  const list = ['txt', 'csv', 'stix'].includes(kind);
  const parts = [`Saved ${facts.name}${list && facts.indicators !== null ? `, ${plural(facts.indicators, 'address', 'addresses')}` : ''}.`];
  if (facts.excludedSources) parts.push(`Left out: ${exclusionWords(facts.excludedReasons) || plural(facts.excludedSources, 'address', 'addresses')}.`);
  if (facts.skippedSources) parts.push(`${plural(facts.skippedSources, 'source')} without an IP address ${facts.skippedSources === 1 ? 'was' : 'were'} skipped.`);
  if (facts.caseUnavailable) parts.push(`${plural(facts.caseUnavailable, 'attached event')} could not be read and ${facts.caseUnavailable === 1 ? 'is' : 'are'} missing.`);
  if (facts.truncated) parts.push(`Read from the newest ${formatCount(facts.scanned)} events, so older visitors may be missing.`);
  return parts.join(' ');
}

// scope: exactly one of { session | source | campaign | investigation |
// window }. `covers` completes "the addresses of …" and "every event of …".
// `source` when the scope is one source. `wide` for a window: files can be
// refused as too large, and the panel then says what does work.
export function downloadActions(ctx, { scope, report = null, covers = 'this visit', source = '', wide = false }) {
  const canReport = Boolean(report) && ctx.can('reports.download');
  const canExport = ctx.can('evidence.export');
  if (!canReport && !canExport) {
    return h('p', { class: ['muted', 'downloads__none'] }, icon('info', { size: 'sm' }), ' Your role cannot download files. Each download is a recorded read of the evidence, so it needs its own permission.');
  }
  const status = h('p', { class: ['downloads__status', 'muted'], role: 'status' });
  const run = async (btn, fetcher, kind, label) => {
    btn.disabled = true;
    status.textContent = `Preparing ${label}…`;
    try {
      const facts = await saveResponse(await fetcher(), kind);
      status.textContent = savedText(facts, kind);
      toast('ok', `Saved ${facts.name}. The download was recorded in the audit trail.`);
    } catch (err) {
      const large = err?.status === 503;
      status.textContent = large && kind === 'stix' ? 'Too many addresses for one STIX file, so nothing was saved. The address list and the CSV hold the same addresses.'
        : large && EVENT_FORMATS.some((f) => f.format === kind) ? `Too many events for one file, so nothing was saved. ${wide ? 'Choose a shorter window, or one visitor.' : 'Choose one visit or one source.'}`
          : err?.status === 404 ? 'It is no longer held in memory, so no file could be made.'
            : err?.status === 400 ? 'This server cannot make a file for this selection. A newer one can.'
              : `Could not prepare ${label}. ${describeError(err).detail}`;
    } finally {
      btn.disabled = false;
    }
  };
  const button = (label, onClick, hint) => {
    const b = h('button', { class: ['btn', 'btn--sm'], type: 'button', title: hint || null }, icon('download', { size: 'sm' }), label);
    b.addEventListener('click', () => onClick(b));
    return b;
  };
  const group = (title, note, buttons) => h('div', { class: 'downloads__group' }, h('p', { class: 'downloads__title' }, title), note ? h('p', { class: ['muted', 'downloads__note'] }, note) : null, h('div', { class: 'btn-row' }, buttons));
  const own = scopeMeta(source);
  const addresses = canExport ? (own
    ? h('div', { class: 'downloads__group' }, h('p', { class: 'downloads__title' }, 'Addresses'), h('p', { class: ['muted', 'downloads__note'] }, `There is no address to list: ${own.key === 'loopback' ? 'this one is the machine’s own' : 'this one is not on the internet'}, and blocking it would hit you.`))
    : group('Addresses', `The public addresses of ${covers}. Those of this machine and of private networks are left out. Contact with a decoy is a weak signal: 15 of 100 in the file.`,
      FORMATS.map(([fmt, label, hint]) => button(label, (b) => run(b, () => ctx.api.exportIndicators(scope, fmt), fmt, `the ${label.toLowerCase().replace('csv', 'CSV').replace('stix', 'STIX')} file`), hint)))) : null;
  // Older servers without the route answer 404, which the status line says.
  const events = canExport && ctx.api.exportEvents ? group('Events, for a SIEM', `Every recorded event of ${covers}, up to 2 MiB. You import it: AegisMesh sends nothing.`,
    EVENT_FORMATS.map((f) => button(f.label, (b) => run(b, () => ctx.api.exportEvents(scope, f.format), f.format, `the ${f.label} file`), f.hint))) : null;
  return h('div', { class: 'downloads' },
    canReport ? group('Report', 'Markdown, with every step or note. Long: for the record, not for a message.', button('Full report', (b) => run(b, report, 'report', 'the report'))) : null,
    addresses, events,
    canExport ? null : h('p', { class: ['muted', 'downloads__note'] }, 'Address and event files need the export permission, which your role does not include.'),
    status);
}
