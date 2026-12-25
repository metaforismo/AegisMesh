// Rules: which fired, which stayed quiet, and what each one looks for.
//
// The catalog (GET /rules) has no counts; the overview's `top_rules` lists
// every rule cited in the window, so a rule that is missing there fired on
// nothing. Without an overview the screen says so and lists the catalog. A
// row opens in place: what to check next, what a match can do, and what the
// rule relates to.

import { h, mount } from '../lib/dom.js';
import { href } from '../lib/route.js';
import { severityRank } from '../lib/taxonomy.js';
import { formatCount } from '../lib/format.js';
import { plural } from '../lib/insight.js';
import { pageHead, sevChip, segmented, empty, actionChip } from '../ui/components.js';
import { ruleActionMeta } from '../lib/catalogs.js';
import { frameworkChips } from '../ui/story.js';
import { icon } from '../ui/icons.js';
import { WINDOW_TEXT, windowStart } from './decoys.js';

const FAMILIES = [['', 'All'], ['detection', 'Detection'], ['correlation', 'Correlation']];
const WINDOWS = [['24h', '24h'], ['7d', '7d']];
const str = (v) => (typeof v === 'string' ? v : '');

function ruleRow(r, { events, max, since, hasAction }) {
  const fired = events > 0;
  const fill = h('span', { class: 'meter__fill' });
  fill.style.transform = `scaleX(${(fired ? Math.max(0.02, events / max) : 0).toFixed(4)})`;
  const frameworks = Array.isArray(r.frameworks) && r.frameworks.length ? r.frameworks : null;
  return h('li', { class: ['rrow', r.enabled ? '' : 'is-off'], 'data-rule': r.id }, h('details', null,
    h('summary', { class: 'rrow__sum' },
      h('span', { class: 'rrow__sev' }, sevChip(r.severity, r.family === 'correlation' ? { none: 'Signal' } : {})),
      h('span', { class: 'rrow__what' },
        h('span', { class: 'rrow__title' }, h('strong', null, r.title || r.id), ' ', h('code', null, r.id)),
        str(r.description) ? h('span', { class: 'rrow__desc' }, r.description) : null),
      h('span', { class: 'rrow__count' }, fired
        ? [h('span', null, h('strong', null, formatCount(events)), events === 1 ? ' event' : ' events', r.enabled === false ? h('span', { class: 'note' }, ', now off') : null), h('span', { class: 'meter', 'aria-hidden': 'true' }, fill)]
        : h('span', { class: 'note' }, r.enabled ? (events === null ? '' : 'Quiet') : 'Switched off')),
      icon('chevron-down', { size: 'sm', className: 'rrow__go' })),
    h('div', { class: 'rrow__more' },
      str(r.guidance) ? h('div', null, h('h3', null, 'Check next'), h('p', null, r.guidance)) : null,
      hasAction ? h('div', null, h('h3', null, 'On a match'), h('p', null, actionChip(ruleActionMeta(r))), h('p', { class: 'note' }, ruleActionMeta(r)?.hint || '')) : null,
      frameworks ? h('div', null, h('h3', null, 'Relates to'), frameworkChips(frameworks)) : null,
      h('p', { class: 'rrow__links' }, h('a', { class: ['btn', 'btn--sm'], href: href('events', fired ? { rule: r.id, since } : { rule: r.id }) }, fired ? 'Show these events' : 'Any older events')))));
}

export default {
  title: 'Rules',
  async render(root, ctx) {
    const window = ctx.route.query.window === '24h' ? '24h' : '7d';
    const family = FAMILIES.some(([f]) => f === ctx.route.query.family) ? ctx.route.query.family : '';
    const opts = { signal: ctx.signal };
    const [res, ov] = await Promise.all([ctx.api.rules(opts), ctx.api.overview ? ctx.api.overview(window, opts).catch(() => null) : null]);
    const all = Array.isArray(res.rules) ? res.rules : [];
    const counts = Array.isArray(ov?.top_rules) ? new Map(ov.top_rules.map((t) => [t.rule_id, Number(t.events) || 0])) : null;
    const eventsOf = (r) => (counts ? counts.get(r.id) || 0 : null);
    const when = WINDOW_TEXT[window];
    const since = windowStart(window);
    const hasAction = all.some((r) => typeof r.observe_only === 'boolean');
    ctx.tools?.(counts ? segmented({ label: 'Time window', options: WINDOWS, value: window, onChange: (w) => ctx.navigate(href('rules', { family, window: w })) }) : null);

    const pool = all.filter((r) => !family || r.family === family);
    const firedIn = (list) => list.filter((r) => eventsOf(r) > 0).sort((a, b) => eventsOf(b) - eventsOf(a) || (a.id < b.id ? -1 : 1));
    const fired = firedIn(all);
    const off = all.filter((r) => r.enabled === false).length;
    const max = fired.length ? eventsOf(fired[0]) : 1;
    const bySeverity = (a, b) => severityRank(b.severity) - severityRank(a.severity) || (a.id < b.id ? -1 : 1);

    const slot = h('div', { class: 'rgroups' });
    const status = h('p', { class: 'visually-hidden', role: 'status' });
    const paint = (q) => {
      const needle = q.trim().toLowerCase();
      const list = needle ? pool.filter((r) => [r.id, r.title, r.description, r.guidance].some((t) => str(t).toLowerCase().includes(needle))) : pool;
      const group = (title, rows) => (rows.length ? h('section', { class: 'area', 'aria-label': title },
        h('div', { class: 'area__head' }, h('h2', null, title), h('span', { class: 'note' }, plural(rows.length, 'rule'))),
        h('ul', { class: 'rrows' }, rows.map((r) => ruleRow(r, { events: eventsOf(r), max, since, hasAction })))) : null);
      const hot = firedIn(list);
      const rest = list.filter((r) => !hot.includes(r));
      if (needle) status.textContent = plural(list.length, 'rule');
      mount(slot, list.length
        ? counts ? [group('Fired', hot), group('Quiet', rest.filter((r) => r.enabled !== false).sort(bySeverity)), group('Switched off', rest.filter((r) => r.enabled === false).sort(bySeverity))]
          : group('Every rule', [...list].sort(bySeverity))
        : h('div', { class: 'area' }, empty(needle ? 'No rule matches' : 'No rules', needle ? 'Try a rule id, a word from its title, or what it looks for.' : 'The server lists none here.', null, { icon: 'rules' })));
    };
    const search = h('input', { class: 'input', type: 'search', placeholder: 'Find a rule', 'aria-label': 'Find a rule', autocomplete: 'off', spellcheck: 'false', 'data-search': '' });
    search.addEventListener('input', () => paint(search.value));
    paint('');

    mount(root,
      pageHead({
        title: counts ? (fired.length ? `${fired.length} of ${all.length} rules fired in ${when}` : `None of the ${all.length} rules fired in ${when}`) : `${all.length - off} of ${all.length} rules are on`,
        lead: [
          fired.length ? ['Most often ', h('a', { class: 'lead-link', href: href('events', { rule: fired[0].id, since }) }, h('strong', null, fired[0].title || fired[0].id)), `, on ${plural(max, 'event')}. `] : counts ? null : 'This server did not say which fired. ',
          off ? `${off} ${off === 1 ? 'is' : 'are'} switched off.` : null,
        ],
        about: [
          ['Two families', 'A detection rule reads one event at a time and gives it a severity. A correlation rule looks across events from one source and writes a signal of its own, with a severity of its own.'],
          hasAction ? ['On a match', '“Observe only” rules never select a response. “Can select an action” means that, under the configured severity mapping, a match may tag, throttle, isolate or refuse the decoy’s own connection; nothing outside the decoy is touched. Each event shows the action actually recorded.']
            : ['On a match', 'This server does not say per rule whether a match only observes. Each event shows its recorded action.'],
          ['Relates to', ['The MITRE ATT&CK, MITRE ATLAS and OWASP LLM 2025 entries a rule is about. Editorial references, not a claim of coverage or compliance. ', h('a', { href: href('techniques') }, 'Open the techniques')]],
          ['What is counted', 'Indexed events that cite the rule, forwarded copies included. The configuration decides which rules are on; they are read-only here.'],
        ],
      }),
      h('div', { class: 'filterline' },
        h('div', { class: 'input-icon' }, icon('search', { size: 'sm' }), search),
        segmented({ label: 'Rule family', options: FAMILIES, value: family, onChange: (f) => ctx.navigate(href('rules', { family: f, window: window === '7d' ? '' : window })) })),
      status, slot);
  },
};
