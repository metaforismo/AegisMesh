// One event: what the decoy recorded, exactly as received, then what it
// tripped, where it sits in its visit, and the record itself. The same
// detail fills the pane beside a list and the side panel over a story
// (`inDrawer`), where the page already has its heading.

import { h, mount } from '../lib/dom.js';
import { href, isEventId, isOpaqueId, isSessionId } from '../lib/route.js';
import { formatCount, formatDateTime, formatDurationMs } from '../lib/format.js';
import { jsonTokens, tokensToText } from '../lib/json.js';
import { addFilterHref } from '../lib/filters.js';
import { classificationMeta } from '../lib/taxonomy.js';
import { surfaceName, tellingClause } from '../lib/visit.js';
import { sentParts } from '../lib/sent.js';
import { plural } from '../lib/insight.js';
import { pageHead, kv, sevChip, clsChip, evidence, sourceName, seal, chip, eventSummary, toast, labelFor, banner, copyable } from '../ui/components.js';
import { icon } from '../ui/icons.js';
import { sessionTrackView, trackKey } from '../ui/track.js';
import { stageLabel } from '../ui/visit.js';
import { eventLog, eventPage } from '../ui/eventlog.js';
import { describeOrigin, normalizeNodeFilter, originOf, LOCAL } from '../lib/origin.js';
import { ruleChips, statusBadge, attachDialog, originLabel, originContext, syntheticChip } from './shared.js';

// The integrity scope the hub reports for forwarded evidence. The UI words
// it itself and never shows a server-supplied description as interface text.
const HUB_SCOPE = 'hub_payload_hash_consistency';

// A seal, what it means in a few words beside it, and the whole of it for
// "About this data".
function integrityView(integrity, forwarded) {
  const verified = integrity.verified === true;
  const scope = typeof integrity.scope === 'string' ? integrity.scope : '';
  const algo = integrity.algorithm || 'hash';
  if (scope === HUB_SCOPE) {
    return {
      seal: seal(verified, verified ? `Payload ${algo} consistent on this hub` : 'Hub integrity check failed'),
      note: verified ? 'Consistency, not provenance.' : '',
      about: ['What the hash check shows', 'The hub recomputed the payload hash of the forwarded envelope. A match shows the copy was not altered after hashing, not that the content is what the sensor saw. The node id is the origin the hub authenticated when the copy arrived.'],
    };
  }
  return {
    seal: seal(verified, verified ? `Payload ${algo} verified` : 'Integrity check failed'),
    note: '',
    about: scope ? ['What the hash check covers', `Scope reported by the server: ${scope}.`] : forwarded ? ['What the hash check covers', 'The server did not report a scope for this forwarded copy.'] : null,
  };
}

function jsonViewer(value) {
  const { tokens, truncated } = jsonTokens(value);
  const code = h('pre', { class: 'code', tabindex: '0', 'aria-label': 'Stored envelope JSON' },
    tokens.map((t) => (t.type === 'ws' ? t.text : h('span', { class: `json-${t.type}` }, t.text))));
  const copy = h('button', { class: ['btn', 'btn--sm'], type: 'button' }, icon('copy'), 'Copy JSON');
  copy.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(truncated ? JSON.stringify(value, null, 2) : tokensToText(tokens));
      toast('ok', 'Envelope JSON copied.');
    } catch {
      toast('error', 'The browser blocked clipboard access. Select the text and copy it manually.');
    }
  });
  return { code, copy, truncated };
}

// "198.51.100.9 used web", the source as evidence.
function headline(s) {
  const who = s.source ? sourceName(s.source, { max: 60 }) : 'An unnamed source';
  const where = s.sensor?.id || 'a decoy';
  if (s.classification === 'correlation_signal') return s.source ? ['A rule linked what ', who, ' did'] : ['A rule linked several events'];
  return [who, s.classification === 'canary_invocation' ? ` called a tool on ${where}` : ` used ${where}`];
}

// Mark one step of a visit's drawing as the event on this page. The drawing
// redraws itself when its width changes, so the mark is put back each time.
function markHere(el, i) {
  const base = el.querySelector('svg');
  if (!base || i < 0 || typeof MutationObserver !== 'function') return;
  const apply = () => base.querySelectorAll('.visit__step')[i]?.classList.add('is-here');
  new MutationObserver(apply).observe(base, { childList: true });
  apply();
}

// Where the event sits in its visit, drawn once the session answers.
function visitSection(ctx, s, sessionId, { compact, signal, heading }) {
  if (!sessionId) return null;
  const slot = h('div', { class: 'here' }, h('p', { class: 'note' }, 'Reading the visit…'));
  const whole = h('a', { class: compact ? 'here__link' : 'btn', href: href('sessions', sessionId) }, 'Read the whole visit');
  const el = section(heading, 'Its visit', compact ? whole : null, slot);
  Promise.resolve(ctx.api.attackSession?.(sessionId, { signal })).then((d) => {
    if (!d || signal?.aborted) return;
    const timeline = Array.isArray(d.timeline) ? d.timeline : [];
    const node = originOf(s);
    const i = timeline.findIndex((e) => e.event_id === s.id && (e.node_id || LOCAL) === node);
    const track = sessionTrackView(d, { compact, stageLabel, stepHref: (e) => (isEventId(e.event_id) ? eventPage({ id: e.event_id, node: e.node_id && e.node_id !== LOCAL ? { id: e.node_id } : undefined }) : null) });
    const total = Number(d.event_count) || timeline.length;
    const dur = Number(d.duration_ms) || 0;
    mount(slot,
      h('p', { class: 'here__where' }, i >= 0 ? `Step ${formatCount(i + 1)} of ${formatCount(total)}` : `One of ${plural(total, 'event')}`, dur > 0 ? `, in a visit of ${formatDurationMs(dur)}.` : '.'),
      track.el,
      compact ? null : h('div', { class: 'here__foot' }, whole, trackKey()));
    markHere(track.el, i);
  }).catch(() => {
    if (!signal?.aborted) mount(slot, h('p', { class: 'note' }, 'The visit did not load.'), compact ? null : whole);
  });
  return el;
}

const section = (heading, title, aside, ...body) => h('section', { class: 'evsec' },
  h('div', { class: 'evsec__head' }, h(heading, null, title), aside), body);

// How the client named itself, its prompt, its arguments: what a reader looks
// for first, without unfolding the envelope.
function sentList(envelope, shown) {
  const parts = sentParts(envelope, shown);
  return parts.length ? h('dl', { class: 'sent' }, parts.map((p) => h('div', { class: 'sent__part' }, h('dt', null, p.label), h('dd', null, evidence(p.text, { block: true }), p.note ? h('p', { class: 'note' }, p.note) : null)))) : null;
}

// What tripped: rule, its own words for why, severity.
function findingList(findings) {
  return h('ul', { class: 'trips' }, findings.map((f) => h('li', { class: 'trip' },
    h('span', { class: 'trip__top' }, h('a', { href: href('events', { rule: f.rule_id }), title: `Events citing ${f.rule_id}` }, h('code', null, f.rule_id)), sevChip(f.severity),
      f.confidence ? h('span', { class: 'note' }, `${labelFor(f.confidence)} confidence`) : null),
    h('p', null, f.reason || 'No reason given'))));
}

// Renders one event's detail into `root`; resolves to the response.
export async function renderEventDetail(root, ctx, id, { node = '', inDrawer = false, signal = ctx.signal, attached = null } = {}) {
  const [d, origin] = await Promise.all([
    ctx.api.event(id, normalizeNodeFilter(node), { signal }),
    originContext(ctx, signal),
  ]);
  const s = d.summary || {};
  const integrity = d.integrity || {};
  const nodeRef = d.node || s.node || null;
  const o = describeOrigin(nodeRef);
  const forwarded = !o.local;
  const showOrigin = forwarded || origin.accepting;
  const iv = integrityView(integrity, forwarded);
  const findings = Array.isArray(d.findings) ? d.findings : [];
  const related = Array.isArray(d.related) ? d.related : [];
  const invs = Array.isArray(d.investigations) ? d.investigations : [];
  const viewer = jsonViewer(d.envelope ?? null);
  const isSignal = s.classification === 'correlation_signal';
  // The retained analysis session holding this event (newer servers).
  // "" means outside the retained sessions; absent means not reported.
  const sessionId = isSessionId(d.session_id) ? d.session_id : '';
  const heading = inDrawer ? 'h3' : 'h2';

  // Investigations annotate bare event ids, which resolve to local
  // observations only; a forwarded copy cannot be attached.
  const attach = ctx.can('investigations.write') && !forwarded ? h('button', { class: ['btn', inDrawer ? '' : 'btn--primary'], type: 'button' }, 'Add to a case') : null;
  attach?.addEventListener('click', async () => {
    try {
      const inv = await attachDialog(ctx, id);
      if (inv?.id) {
        toast('ok', 'Evidence attached.');
        if (attached) attached(inv);
        else ctx.rerender();
      }
    } catch (err) {
      toast('error', err?.message || 'Could not load the cases.');
    }
  });

  const facts = h('span', null, `${classificationMeta(s.classification).label}${s.sensor?.kind && !isSignal ? ` over ${surfaceName(s.sensor.kind)}` : ''}, ${formatDateTime(s.time)}.`);
  const flags = [forwarded ? h('span', { class: 'note' }, 'Forwarded copy, best effort.') : null, s.synthetic === true ? syntheticChip() : null];

  // Why it is severe, before the request itself: the line a visitor sent
  // often looks like any other.
  const why = isSignal ? '' : tellingClause(s.rule_ids, { severity: s.severity });
  const recorded = h('div', { class: 'recorded' },
    why ? h('p', { class: 'recorded__why' }, why) : null,
    // A signal's text is the rule's own, with what it quotes as evidence.
    isSignal ? h('p', { class: 'recorded__rule' }, eventSummary(s)) : evidence(s.summary || '(no summary)', { block: true }),
    sentList(d.envelope, s.summary),
    integrity.verified ? null : banner('danger', forwarded ? 'Hash mismatch: do not trust this copy' : 'Hash mismatch: do not trust this record', integrity.error ? h('p', null, evidence(integrity.error)) : null));

  const tripped = section(heading, isSignal ? 'What fired' : 'What it tripped', null,
    findings.length ? findingList(findings) : (s.rule_ids || []).length ? h('p', null, ruleChips(s.rule_ids, undefined, { max: 12 })) : h('p', { class: 'quiet' }, 'No rule matched. Still recorded.'));
  const linked = related.length || isSignal ? section(heading, isSignal ? 'The events it links' : 'Linked by a rule', null,
    related.length ? eventLog(related, { label: 'Related events', origin: origin.accepting || 'auto', source: false }).el : h('p', { class: 'quiet' }, 'The events it links can no longer be read here.')) : null;
  const visit = visitSection(ctx, s, sessionId, { compact: inDrawer, signal, heading });
  const cases = forwarded
    ? section(heading, 'Cases', null, h('p', { class: 'quiet' }, 'Cases hold this node’s own events only.'))
    : invs.length ? section(heading, 'Cases', null, h('ul', { class: 'plain-list' }, invs.map((i) => h('li', { class: 'btn-row' }, isOpaqueId(i.id) ? h('a', { href: href('investigations', i.id) }, i.title) : i.title, statusBadge(i.status))))) : null;
  const record = section(heading, 'Record', null, kv([
    ...(showOrigin ? [['Origin', h('span', { class: 'btn-row' }, originLabel(nodeRef),
      o.linkable ? h('a', { href: href('events', { node: o.id }) }, 'Its events') : o.local ? h('a', { href: href('events', { node: LOCAL }) }, 'Its events') : null)]] : []),
    ['Event id', copyable(s.id, { label: 'event id' })],
    ['Integrity', h('span', { class: 'btn-row' }, iv.seal, iv.note ? h('span', { class: 'note' }, iv.note) : null)],
    ['Sequence', String(s.seq ?? '—')],
    s.sensor?.listen ? ['Listening on', h('code', null, s.sensor.listen)] : null,
    s.action ? ['Decoy’s action', chip(s.action, { mono: true })] : null,
    typeof d.session_id === 'string' && !sessionId ? ['Visit', h('span', { class: 'muted' }, 'Outside the newest analysed events')] : null,
  ]));
  const envelope = h('details', { class: ['fold', 'envelope'], open: !inDrawer },
    h('summary', null, 'Stored envelope'),
    h('div', { class: 'envelope__bar' }, h('p', { class: 'note' }, viewer.truncated ? ['Cut to fit. The full record: ', h('code', null, 'aegismesh inspect')] : 'Untrusted content, shown unmodified.'), viewer.copy),
    viewer.code);

  if (inDrawer) {
    mount(root, h('div', { class: ['pane__in', 'evpane'] },
      h('div', { class: 'pane__head' },
        h('div', { class: 'pane__title' }, h('h2', { id: 'pane-title', tabindex: '-1' }, headline(s)), sevChip(s.severity, isSignal ? { none: 'Signal' } : {})),
        h('p', { class: 'pane__facts' }, facts, ' ', flags)),
      recorded, narrowRow(s), tripped, linked, visit, cases, record,
      h('div', { class: 'btn-row' }, attach, h('a', { class: ['btn', 'btn--quiet'], href: eventPage({ id: s.id || id, node: nodeRef || undefined }) }, 'Open as a page')),
      envelope));
    return d;
  }
  mount(root,
    pageHead({
      crumbs: [['Events', '#/events'], s.source ? [evidence(s.source, { max: 28 }), href('sources', s.source)] : null, ['Event', null]],
      title: headline(s),
      lead: [sevChip(s.severity, isSignal ? { none: 'Signal' } : {}), facts, ' ', flags],
      actions: [attach],
      about: [
        ['What this is', 'One observation, exactly as the decoy recorded it. It is not an incident, and a source is an address as recorded, not a verified identity.'],
        ['What the rules say', 'Reasons are written with the rule. They never quote the matched input.'],
        iv.about,
        ['The envelope', 'The complete aegismesh.event/v1 record. Every string in it is untrusted.'],
        forwarded ? ['Forwarded copies', 'Another node saw this event and forwarded it to this hub. Forwarding is best effort, and that node’s own store is the authoritative record. The hub cannot command the node or fetch anything from it.'] : null,
        forwarded ? ['Cases', 'A case holds this node’s own events only. Open one on the forwarding node, or note the event id there.'] : null,
      ],
    }),
    h('div', { class: 'evpage' },
      recorded,
      visit,
      h('div', { class: 'story-layout' },
        h('div', { class: 'area evpage__main' }, tripped, linked, envelope),
        h('div', { class: 'story-side' }, cases, section(heading, 'More like it', null, narrowRow(s)), record))));
  return d;
}

// The keyboard path to "only this": Events filtered to one property of this
// event. The source key stays evidence inside its link.
function narrowRow(s) {
  const links = [];
  const add = (key, value, ...label) => {
    const target = addFilterHref({}, key, value);
    if (target) links.push(h('a', { class: ['btn', 'btn--sm'], href: target }, label));
  };
  if (s.source) add('source', s.source, evidence(s.source, { max: 24 }));
  if (s.sensor?.id) add('sensor', s.sensor.id, h('code', null, s.sensor.id));
  if (s.classification) add('classification', s.classification, clsChip(s.classification));
  for (const r of (Array.isArray(s.rule_ids) ? s.rule_ids : []).slice(0, 4)) add('rule', r, h('code', null, r));
  return links.length ? h('div', { class: 'narrow' }, h('span', { class: 'note' }, 'Show only'), links) : null;
}

export default {
  title: 'Event',
  async render(root, ctx) {
    await renderEventDetail(root, ctx, ctx.route.params.id, { node: ctx.route.query.node });
    ctx.setTitle?.(String(ctx.route.params.id || '').slice(0, 8));
  },
};
