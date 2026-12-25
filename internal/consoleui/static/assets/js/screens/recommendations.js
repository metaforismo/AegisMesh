// Recommendations: what the server suggests someone looks at. Each distinct
// proposal is a row; the chosen one says what to check, in what order, when
// it is nothing, and shows the events behind it. Proposals only: nothing
// here changes a sensor, a policy or a remote host.

import { h, mount } from '../lib/dom.js';
import { href, isEventId, isOpaqueId, withQuery } from '../lib/route.js';
import { capitalize, isDecoyKind } from '../lib/taxonomy.js';
import { formatCount } from '../lib/format.js';
import { plural } from '../lib/insight.js';
import { surfaceName } from '../lib/visit.js';
import { pageHead, clsChip, glyph, chip, empty, labelFor, segmented } from '../ui/components.js';
import { createListPane, WIDE } from '../ui/listpane.js';
import { eventLog } from '../ui/eventlog.js';
import { ruleChips } from './shared.js';

const LIMITS = ['20', '100', '1000'];
const EVIDENCE_SHOWN = 6;

const items = (v) => (Array.isArray(v) ? v : []).filter((x) => typeof x === 'string' && x);

// Identical proposals (same classification, sensor, wording, rules and
// conflicts; only the evidence differs) read as one with how many times it
// was proposed and all of its evidence, so 1000 canary hits on one decoy are
// one thing to review, not a thousand. Order: first appearance.
export function groupRecommendations(recs) {
  const groups = new Map();
  for (const r of Array.isArray(recs) ? recs : []) {
    if (!r || typeof r !== 'object') continue;
    const key = JSON.stringify([r.classification, r.sensor_id, r.sensor_kind, r.summary, r.operator_review, r.next_steps, r.false_positive_notes, r.rule_ids, r.conflicts]);
    const g = groups.get(key);
    if (g) {
      g.count++;
      g.evidence.push(...(Array.isArray(r.evidence) ? r.evidence : []));
      g.source_resolution = null;
    } else {
      groups.set(key, { ...r, count: 1, evidence: [...(Array.isArray(r.evidence) ? r.evidence : [])] });
    }
  }
  return [...groups.values()];
}

// The row says what sets a proposal apart (where, and which rules); the
// server's sentence, often the same for many, is under it.
const headlineOf = (r) => {
  const where = r.sensor_id && isDecoyKind(r.sensor_kind) ? ` on ${r.sensor_id}` : '';
  if (r.classification === 'canary_invocation') return `Decoy tool called${where}`;
  if (r.classification === 'correlation_signal' || r.sensor_kind === 'correlation') return 'Events linked by a rule';
  return `Rule matched${where}`;
};
const whereText = (r) => (r.sensor_id && isDecoyKind(r.sensor_kind) ? `on ${r.sensor_id}, ${surfaceName(r.sensor_kind)}` : r.sensor_kind === 'correlation' ? 'across decoys' : r.sensor_id || '');

// The events behind it, read when it is opened: the words a visitor sent say
// more than an id and a hash, which stay in the fold.
function evidenceSection(ctx, r, signal) {
  const list = r.evidence.filter((e) => e && typeof e === 'object');
  const ids = [...new Set(list.map((e) => e.event_id).filter(isEventId))];
  const slot = h('div', null, h('p', { class: 'note' }, ids.length ? 'Reading the events…' : 'No event is linked.'));
  if (ids.length && ctx.api.event) {
    Promise.all(ids.slice(0, EVIDENCE_SHOWN).map((id) => ctx.api.event(id, '', { signal }).then((d) => d?.summary || null, () => null))).then((got) => {
      if (signal?.aborted) return;
      const events = got.filter(Boolean);
      mount(slot, events.length ? eventLog(events, { label: 'Events behind this proposal', origin: 'auto' }).el : null,
        events.length < Math.min(ids.length, EVIDENCE_SHOWN) ? h('p', { class: 'note' }, `${plural(Math.min(ids.length, EVIDENCE_SHOWN) - events.length, 'event')} can no longer be read here.`) : null);
    });
  }
  return h('section', { class: 'evsec' }, h('div', { class: 'evsec__head' }, h('h3', null, 'The events behind it'), ids.length > EVIDENCE_SHOWN ? h('span', { class: 'note' }, `${EVIDENCE_SHOWN} of ${formatCount(ids.length)}`) : null), slot,
    list.length ? h('details', { class: 'fold' }, h('summary', null, `Ids and hashes of ${plural(list.length, 'event')}`),
      h('ul', { class: ['plain-list', 'hashes'] }, list.slice(0, 200).map((e) => h('li', null,
        isEventId(e.event_id) ? h('a', { href: href('events', e.event_id) }, h('code', null, e.event_id)) : h('code', null, String(e.event_id ?? '')),
        h('code', { class: 'hash' }, `sha256 ${String(e.payload_sha256 ?? '')}`),
        h('span', { class: 'note' }, `${labelFor(e.verification)}, ${labelFor(e.integrity_scope).toLowerCase()}`))))) : null);
}

function detail(ctx, r, signal, { heading = true } = {}) {
  const next = items(r.next_steps);
  const nothing = items(r.false_positive_notes);
  const conflicts = Array.isArray(r.conflicts) ? r.conflicts : [];
  return h('div', { class: 'pane__in' },
    h('div', { class: 'pane__head' },
      heading ? h('div', { class: 'pane__title' }, h('h2', { id: 'pane-title', tabindex: '-1' }, capitalize(r.summary || 'Recommendation'))) : null,
      h('p', { class: ['pane__facts', 'recfacts'] }, clsChip(r.classification), h('span', null, whereText(r)), h('span', null, r.count > 1 ? `proposed ${formatCount(r.count)} times` : 'proposed once'), (r.rule_ids || []).length ? ruleChips(r.rule_ids, undefined, { max: 8 }) : null)),
    r.operator_review || next.length ? h('section', { class: 'evsec' }, h('h3', null, 'What to check'),
      r.operator_review ? h('p', null, r.operator_review) : null,
      next.length ? h('ol', { class: 'todo' }, next.map((t) => h('li', null, t))) : null) : null,
    nothing.length ? h('section', { class: 'evsec' }, h('h3', null, 'When it is nothing'), nothing.map((t) => h('p', null, t))) : null,
    conflicts.length ? h('section', { class: 'evsec' }, h('h3', null, 'What speaks against it'),
      h('ul', { class: 'plain-list' }, conflicts.map((c) => h('li', null, chip(String(c.code ?? ''), { mono: true }), ` ${labelFor(c.resolution)}. `, c.note, ' ', (c.rule_ids || []).length ? ruleChips(c.rule_ids) : null)))) : null,
    evidenceSection(ctx, r, signal),
    r.source_resolution ? h('p', { class: 'note' }, `Source events: ${formatCount(r.source_resolution.resolved)} can still be read here, ${formatCount(r.source_resolution.unresolved)} cannot.`) : null);
}

export default {
  title: 'Recommendations',
  async render(root, ctx) {
    const limit = LIMITS.includes(ctx.route.query.limit) ? ctx.route.query.limit : '20';
    const report = await ctx.api.recommendations(Number(limit), { signal: ctx.signal });
    const raw = Array.isArray(report.recommendations) ? report.recommendations : [];
    const recs = groupRecommendations(raw).map((r, i) => ({ ...r, key: isOpaqueId(r.id) ? r.id : `rec-${i}` }));
    const media = globalThis.matchMedia?.(WIDE);
    const wide = Boolean(media?.matches);
    const capped = raw.length >= Number(limit);

    const lines = (r) => [
      h('span', { class: 'rec__head' }, glyph(r.classification), h('span', { class: 'case__title' }, headlineOf(r))),
      h('span', { class: ['vrow__facts', 'rec__what'] }, capitalize(r.summary || 'No description')),
      (r.rule_ids || []).length ? h('span', { class: 'rec__rules' }, ruleChips(r.rule_ids, undefined, { max: 4 })) : null];
    const count = (r) => h('span', { class: 'vrow__side' }, h('span', { class: 'reccount', title: `Proposed ${plural(r.count, 'time')}` }, formatCount(r.count), h('span', { class: 'visually-hidden' }, r.count === 1 ? ' proposal' : ' proposals')));
    let split = null;
    let body = null;
    if (wide) {
      const pane = h('section', { class: 'pane', 'aria-labelledby': 'pane-title' });
      const rows = recs.map((r) => h('li', { class: 'vrow', 'data-id': r.key }, h('a', { class: ['vrow__link', 'case__link'], href: withQuery(ctx.route, { open: r.key }), 'data-row-link': '' }, h('span', { class: 'vrow__main' }, lines(r)), count(r))));
      split = createListPane(ctx, {
        rows: () => rows, pane,
        read: (r) => (recs.some((x) => x.key === r.query.open) ? r.query.open : ''), write: (key) => ({ open: key }),
        load: async (key, signal) => detail(ctx, recs.find((r) => r.key === key), signal),
      });
      body = h('div', { class: 'listdetail' }, h('div', { class: 'listdetail__list' }, h('ol', { class: 'vrows', 'aria-label': 'Proposals' }, rows)), pane);
    } else {
      // No page of its own: a proposal opens in place.
      body = h('div', { class: ['area', 'area--rows'] }, recs.map((r) => {
        const d = h('details', { class: 'recfold' }, h('summary', null, h('span', { class: 'vrow__main' }, lines(r)), count(r)));
        d.addEventListener('toggle', () => { if (d.open && !d.dataset.read) { d.dataset.read = '1'; d.appendChild(detail(ctx, r, ctx.signal, { heading: false })); } });
        return d;
      }));
    }
    const onMedia = () => ctx.rerender();
    media?.addEventListener?.('change', onMedia);

    mount(root,
      pageHead({
        title: recs.length ? `${plural(recs.length, 'thing')} to review${capped ? `, from the newest ${formatCount(raw.length)} proposals` : ''}` : 'Nothing to review',
        lead: recs.length ? ['Proposals only: nothing is changed.', recs.length < raw.length && !capped ? h('span', { class: 'page-head__qual' }, ` ${plural(raw.length, 'proposal')}, identical ones shown once.`) : null] : null,
        about: [
          ['What these are', `Suggestions the server derives from stored signals, always the same way from the same evidence. Mode: ${labelFor(report.mode || 'dry_run').toLowerCase()}. Interpretation: ${labelFor(report.interpretation || 'signal_not_incident').toLowerCase()}. A recommendation is a prompt for a person to look, not a verdict.`],
          ['What happens if you ignore one', 'Nothing. Acting on one is your decision, outside AegisMesh: it changes no sensor, policy or remote host.'],
          ['The number on a row', 'How many times the same proposal was made. Identical ones are shown once, with all of their evidence.'],
        ],
      }),
      capped || limit !== '20' ? h('div', { class: 'filterline' }, segmented({ label: 'How many proposals to read', options: LIMITS.map((l) => [l, `Newest ${formatCount(Number(l))}`]), value: limit, onChange: (l) => ctx.navigate(href('recommendations', { limit: l === '20' ? '' : l })) })) : null,
      recs.length ? body : h('div', { class: 'area' }, empty('No stored signal asks for a review', '', null, { art: true })));
    return {
      cleanup() { split?.cleanup(); media?.removeEventListener?.('change', onMedia); },
      update: (r) => split?.sync(r),
      mounted: () => split?.sync(ctx.route),
    };
  },
};
