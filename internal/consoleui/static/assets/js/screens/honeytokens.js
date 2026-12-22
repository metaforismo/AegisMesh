// Honeytokens: where each one is planted, and whether it came back.
//
// Every row is one line from the decoy that holds the token to the visitor
// who sent it back: solid when it did, open when it is still waiting. Ids
// and kinds are configuration metadata; the values never leave the server.
// Hits count events in the window whose detection names the id; the sources
// that presented it are received text (evidence).

import { h, mount } from '../lib/dom.js';
import { href, normalizeWindow } from '../lib/route.js';
import { formatCount } from '../lib/format.js';
import { plural } from '../lib/insight.js';
import { rankTokens, tokenKindMeta, tokenSummary, catalogBoundsNote, TOKEN_KINDS } from '../lib/catalogs.js';
import { pageHead, segmented, empty, link, timeEl, evidence, glyph, copyButton } from '../ui/components.js';
import { icon } from '../ui/icons.js';
import { WINDOW_CHOICES, WINDOW_TEXT, windowStart } from './decoys.js';

const MINT = [
  ['A decoy credential', 'aegismesh honeytoken new --kind credential --format openai --id planted-key'],
  ['An agent canary', 'aegismesh honeytoken new --kind agent_canary --format generic --id diagnostic-echo'],
];
const SHOWN = 4;

function mintBlock() {
  return h('div', { class: 'mint' },
    h('p', null, 'The command prints a fresh fake value and the YAML for the configuration’s ', h('code', null, 'honeytokens'), ' list. It writes nothing. Plant it only in decoy material you own. Never use a real credential.'),
    h('ul', { class: 'mint__list' }, MINT.map(([what, cmd]) => h('li', null,
      h('span', { class: 'note' }, what),
      h('span', { class: 'copyable' }, h('code', { class: 'cmd' }, cmd), copyButton(cmd, 'command'))))));
}

function tokenRow(t, focus) {
  const kind = tokenKindMeta(t.kind);
  const back = t.hits > 0;
  return h('li', { class: ['troute', back ? 'is-back' : 'is-waiting', focus === t.id ? 'is-focus' : ''], 'data-token': t.id },
    h('div', { class: 'troute__token' },
      h('h3', null, icon(kind.shape === 'flag' ? 'flag' : 'key', { size: 'sm' }), h('code', null, t.id)),
      h('p', { class: 'note' }, kind.label)),
    h('div', { class: 'troute__from' }, t.sensorIds.length
      ? [h('span', { class: 'note' }, 'Planted in'), t.sensorIds.map((s) => h('a', { href: href('decoys'), title: `Decoy ${s}` }, h('code', null, s)))]
      : [h('span', { class: 'note' }, 'Not found inline'), h('span', null, 'may be in a separate file')]),
    h('div', { class: 'troute__line', 'aria-hidden': 'true' }, h('i'), back ? glyph('canary_invocation') : h('b')),
    h('div', { class: 'troute__to' }, back
      ? [h('p', null, h('strong', null, `Came back ${t.hits === 1 ? 'once' : t.hits === 2 ? 'twice' : `${formatCount(t.hits)} times`}`), t.lastHit ? h('span', { class: 'note' }, ' ', timeEl(t.lastHit, { relative: true })) : null),
        t.sources.length ? h('ul', { class: 'troute__who' }, t.sources.slice(0, SHOWN).map((s) => h('li', null,
          link(href('sources', s), evidence(s, { max: 32 })),
          h('a', { class: 'note', href: href('sessions', { source: s, window: '7d' }) }, 'Its sessions'))),
          t.sources.length > SHOWN ? h('li', { class: 'note' }, `and ${plural(t.sources.length - SHOWN, 'other source')}`) : null) : null]
      : h('p', { class: 'quiet' }, 'Still waiting')));
}

function meaning() {
  return h('section', { class: 'band__col' }, h('h2', null, 'What it means when one comes back'),
    h('ul', { class: 'meaning' }, Object.entries(TOKEN_KINDS).map(([kind, m]) => h('li', null,
      h('p', null, h('strong', null, m.label), ' ', h('code', null, m.rule)),
      h('p', null, m.means),
      h('p', { class: 'note' }, m.not)))));
}

export default {
  title: 'Honeytokens',
  async render(root, ctx) {
    const window = normalizeWindow(ctx.route.query.window);
    const when = WINDOW_TEXT[window];
    const res = await ctx.api.honeytokens(window, { signal: ctx.signal });
    const tokens = rankTokens(res?.honeytokens);
    const sum = tokenSummary(res?.honeytokens);
    const since = windowStart(window);
    const focus = typeof ctx.route.query.t === 'string' ? ctx.route.query.t : '';
    ctx.tools?.(segmented({ label: 'Time window', options: WINDOW_CHOICES, value: window, onChange: (w) => ctx.navigate(href('honeytokens', { window: w })) }));
    const about = [
      ['Values are never shown', 'The console receives ids and kinds only. The values stay in the node’s configuration and are scrubbed from stored evidence, so nothing here can reveal one.'],
      ['What is counted', catalogBoundsNote(res?.bounds, when)],
      ['Planted in', 'Found in the replies written in the configuration itself. A token kept in a separate body file is not detected here.'],
      ['A source is an address', 'Not a person: several people can share one through NAT or a proxy.'],
    ];

    if (!tokens.length) {
      mount(root, pageHead({ title: 'No honeytokens configured', about }),
        h('div', { class: 'area' }, empty('Nothing is planted yet', 'A honeytoken is a fake value that exists only in your decoys, so whoever sends it back has read one.', mintBlock(), { art: 'tokens' })));
      return null;
    }

    const rows = tokens.map((t) => ({ id: t.id, el: tokenRow(t, focus) }));
    const all = sum.withHits === sum.tokens;
    mount(root,
      pageHead({
        title: sum.withHits === 0 ? `None of the ${plural(sum.tokens, 'token')} came back in ${when}`
          : all ? `${sum.tokens === 1 ? 'The token' : sum.tokens === 2 ? 'Both tokens' : `All ${sum.tokens} tokens`} came back in ${when}`
            : `${sum.withHits} of ${sum.tokens} tokens came back in ${when}`,
        lead: sum.hits
          ? [h('a', { class: 'lead-link', href: href('events', { rule: 'HT-001', since }) }, 'Planted credentials'), ' and ', h('a', { class: 'lead-link', href: href('events', { rule: 'AGT-001', since }) }, 'agent canaries'), ` were seen in ${plural(sum.hits, 'event')}. Whoever sent one had read a decoy.`]
          : 'A token has no other use, so silence means nobody has tried one.',
        about,
      }),
      h('ul', { class: ['area', 'troutes'], 'aria-label': 'Honeytokens, those that came back first' }, rows.map((r) => r.el)),
      h('div', { class: ['band', 'band--flush'] },
        meaning(),
        h('section', { class: 'band__col' }, h('h2', null, 'Plant another'), mintBlock())));

    // ?t=<id> (from a decoy) marks the row and brings it into view.
    const mark = (id) => {
      for (const r of rows) r.el.classList.toggle('is-focus', r.id === id);
      rows.find((r) => r.id === id)?.el.scrollIntoView?.({ block: 'center' });
    };
    return {
      mounted: () => { if (focus) mark(focus); },
      update: (route) => mark(typeof route.query.t === 'string' ? route.query.t : ''),
    };
  },
};
