// Node: is it healthy, and is anything being lost on the way?
//
// The main drawing follows an event from the decoys to this console, one
// lane per class the runtime keeps apart (ADR-0028): important events have a
// reserved queue and are written even when the disk is low; ordinary ones
// are the first to go. Each loss is printed where it happened.
//
// Two different questions, answered apart: was anything lost on the way in,
// and how far back can this console read. A full window of evidence on disk
// is no promise that all of it can be read here.

import { h, mount } from '../lib/dom.js';
import { href } from '../lib/route.js';
import { formatCount, formatBytes, formatDuration, formatMoment } from '../lib/format.js';
import { evidenceLoss } from '../lib/loss.js';
import { plural } from '../lib/insight.js';
import { readCoverage } from '../lib/coverage.js';
import { pageHead, kv, timeEl, link } from '../ui/components.js';
import { icon } from '../ui/icons.js';

const DOC = 'https://github.com/metaforismo/AegisMesh/blob/master/docs/troubleshooting.md#evidence';

// The one sentence an operator came for, worst first.
export function nodeAnswer(n) {
  const l = evidenceLoss(n);
  const down = Math.max(0, (Number(n?.sensors?.wanted) || 0) - (Number(n?.sensors?.started) || 0));
  if (l.diskLow) return { title: 'The disk is low, and ordinary events are being discarded', tone: 'warn' };
  if (n?.storage?.healthy === false) return { title: 'Evidence storage reports a failure', tone: 'warn' };
  if (l.important) return { title: `${plural(l.important, 'important event')} could not be kept`, tone: 'warn' };
  if (down) return { title: `${plural(down, 'decoy')} did not start${l.total ? `, and ${plural(l.total, 'event')} could not be kept` : ', nothing lost by the others'}`, tone: 'warn' };
  if (l.total) return { title: `Healthy now, but ${plural(l.total, 'event')} could not be kept`, tone: 'warn' };
  if (n?.healthy === false) return { title: 'This node reports itself unhealthy', tone: 'warn' };
  return { title: 'Healthy, and nothing was lost on the way in', tone: 'ok' };
}

// How far back the console reads, and why it stops there. The overview says
// which limit was met (contract r11); /node alone only says that one was.
export function readableFrom(n, cover = null) {
  const idx = n?.index || {};
  const oldest = idx.oldest || '';
  if (!oldest) return { from: '', text: 'Nothing to read yet.', why: '' };
  const from = formatMoment(oldest);
  if (idx.history === 'complete') return { from, text: `Everything on disk can be read here, back to ${from}.`, why: '' };
  if (idx.history === 'unavailable') return { from, text: `What you can read here starts ${from}.`, why: n?.storage?.encrypted ? 'Evidence at rest is encrypted and the runtime holds no key to read it back, so history starts with the process.' : 'This hub also lists forwarded copies, which are kept in memory only, so history starts with the process.' };
  const full = Number(idx.capacity) > 0 && Number(idx.events) >= Number(idx.capacity);
  const limit = cover?.why === 'index_byte_budget' || cover?.why === 'index_event_limit' ? cover.why : full ? 'index_event_limit' : '';
  const why = limit === 'index_byte_budget' ? `The copy in memory reached its limit of 64 MiB at ${formatCount(idx.events)} events, before the ${formatCount(idx.capacity)} it may hold.`
    : limit === 'index_event_limit' ? `The copy in memory holds at most ${formatCount(idx.capacity)} events, and is full.`
      : 'The copy in memory holds the newest events only.';
  return { from, text: `What you can read here starts ${from}. Older evidence is still on disk.`, why };
}

// ---- The way of an event -----------------------------------------------------

function flowTable(n, failed, reach) {
  const l = evidenceLoss(n);
  const idx = n.index || {};
  const started = Number(n.sensors?.started) || 0;
  const wanted = Number(n.sensors?.wanted) || 0;
  const rows = l.split ? [
    { name: 'Important', sub: 'decoy tool calls, planted credentials, high or critical', queue: l.important, disk: 0, cut: false },
    { name: 'Ordinary', sub: 'everything else', queue: l.full, disk: l.shed, cut: l.diskLow },
  ] : [{ name: 'All events', sub: 'this server does not tell them apart', queue: l.total, disk: 0, cut: l.diskLow }];
  const span = rows.length > 1 ? rows.length : null;
  const mark = (state) => h('span', { class: ['nflow__mark', `nflow__mark--${state}`], 'aria-hidden': 'true' });
  const cell = (label, state, text, sub, extra = {}) => h('td', { class: ['nflow__cell', state === 'cut' ? 'is-cut' : '', ...(extra.cls || [])], 'data-label': label, rowspan: extra.rowspan || null },
    mark(state), h('span', { class: 'nflow__text' }, h('strong', null, text), sub ? h('span', null, sub) : null));
  const queueCell = (r) => (r.queue
    ? cell('Queue', 'loss', `${formatCount(r.queue)} lost`, 'the queue was full')
    : cell('Queue', 'ok', 'None lost', ''));
  const diskCell = (r) => {
    if (r.cut) return cell('Disk', 'cut', 'Discarded now', r.disk ? `${formatCount(r.disk)} so far` : 'the disk is low');
    if (r.disk) return cell('Disk', 'loss', `${formatCount(r.disk)} discarded`, 'while the disk was low');
    return n.storage?.healthy === false ? cell('Disk', 'loss', 'Write failure', 'reported by the store') : cell('Disk', 'ok', 'Written', '');
  };
  return h('table', { class: ['nflow', rows.length > 1 ? 'nflow--two' : ''] },
    h('caption', { class: 'visually-hidden' }, 'What happened to events on their way from the decoys to this console, since the node started'),
    h('thead', null, h('tr', null, ['Kind of event', 'Decoys', 'Queue', 'Disk', 'This console'].map((t, i) => h('th', { scope: 'col' }, i ? t : h('span', { class: 'visually-hidden' }, t))))),
    h('tbody', null, rows.map((r, i) => h('tr', { class: r.cut ? 'is-cut' : null },
      h('th', { scope: 'row', class: 'nflow__name' }, h('span', { class: 'nflow__kind' }, r.name), h('span', { class: 'nflow__sub' }, r.sub)),
      i ? null : cell('Decoys', started < wanted ? 'loss' : 'ok', `${formatCount(started)} of ${formatCount(wanted)} running`, failed.length ? h('a', { href: href('sensors') }, `${failed.slice(0, 2).join(', ')}${failed.length > 2 ? ` and ${failed.length - 2} more` : ''} not running`) : '', { rowspan: span, cls: ['nflow__cell--from'] }),
      queueCell(r), diskCell(r),
      i ? null : cell('This console', 'ok', `${formatCount(idx.events)} to read`, reach.from ? `since ${reach.from}` : '', { rowspan: span, cls: ['nflow__cell--to', l.diskLow ? 'is-short' : ''] })))));
}

// What to do, only while there is something to do.
function advice(n) {
  const l = evidenceLoss(n);
  if (l.state === 'none') return null;
  const step = (...body) => h('li', null, body);
  const steps = l.diskLow ? [
    step('Free space on the disk that holds the data directory. Recording resumes by itself once there is 10% more than ', h('code', null, 'storage.min_free_bytes'), '.'),
    step('Or keep less: set ', h('code', null, 'storage.retention.max_bytes'), ' or lower ', h('code', null, 'max_events'), ' in the config file, then restart.'),
    step('What was discarded cannot be recovered. Read counts from this period as a minimum.'),
  ] : [
    l.important ? step('Important events have their own queue, so losing one means both were full: a sustained flood, or a disk that stopped answering.') : step('Ordinary events were lost when more arrived than could be written. Important ones have their own queue and were kept.'),
    step('Look for the burst in the busiest hour, and consider per-source connection limits (', h('code', null, 'max_connections_per_source'), ').'),
    step('What was lost cannot be recovered. The count starts again when the node restarts.'),
  ];
  return h('section', { class: ['area', 'node-advice'], 'aria-labelledby': 'node-advice-t' },
    h('div', { class: 'area__head' }, h('h2', { id: 'node-advice-t' }, l.diskLow ? 'Stop the loss' : 'What this means'), h('a', { href: DOC }, 'Troubleshooting')),
    h('ol', { class: 'node-advice__steps' }, steps));
}

export default {
  title: 'Node',
  async render(root, ctx) {
    const [n, sens, ov] = await Promise.all([
      ctx.api.node({ signal: ctx.signal }),
      ctx.api.sensors ? ctx.api.sensors({ signal: ctx.signal }).catch(() => null) : null,
      ctx.api.overview ? ctx.api.overview('7d', { signal: ctx.signal }).catch(() => null) : null,
    ]);
    const reach = readableFrom(n, readCoverage(ov?.window_coverage));
    const v = n.version || {};
    const st = n.storage || {};
    const idx = n.index || {};
    const con = n.console || {};
    const failed = (Array.isArray(sens?.sensors) ? sens.sensors : []).filter((s) => s?.state && s.state !== 'running').map((s) => String(s.id));
    const answer = nodeAnswer(n);
    const l = evidenceLoss(n);
    const keep = [st.retention?.max_events ? `${formatCount(st.retention.max_events)} events` : '', st.retention?.max_age_days ? plural(st.retention.max_age_days, 'day') : ''].filter(Boolean);

    mount(root,
      pageHead({
        title: answer.title,
        lead: [`Running for ${formatDuration(n.uptime_seconds)}. `,
          l.diskLow ? 'Decoy tool calls, planted credentials and high-severity events are still kept.'
            : l.important && l.ordinary ? `${plural(l.ordinary, 'ordinary event')} were lost too.`
              : l.total ? 'Counts across the console leave the lost ones out.'
                : 'Losses are counted from the start of the process.',
          reach.from && idx.history !== 'complete' ? ` ${reach.text}` : ''],
        about: [
          ['How evidence is protected', 'The queue between the decoys and the disk is bounded, so a flood cannot exhaust the machine. Important events have a reserved part of it. When free space falls under storage.min_free_bytes, ordinary events are refused and important ones are still written.'],
          ['Counts of lost events', 'They start at zero with the process, and say how many, not which.'],
          ['How far back you can read', `${reach.text} ${reach.why} aegismesh inspect reads what is on disk.`],
          ['Healthy', 'Every configured decoy started, the store can write, and the disk is above its limit. It says nothing about your other systems.'],
        ].filter(Boolean),
      }),
      flowTable(n, failed, reach),
      advice(n),
      h('div', { class: 'band node-facts' },
        h('section', { class: 'band__col' }, h('h2', null, 'On disk'), kv([
          ['Size', `${formatBytes(st.bytes)} in ${plural(Number(st.segments) || 0, 'file')}`],
          ['Kept for', keep.length ? `${keep.join(' or ')}, whichever comes first` : 'No limit set'],
          ['Encrypted', st.encrypted ? 'Yes' : 'No'],
          typeof st.healthy === 'boolean' ? ['Store', st.healthy ? 'Writable and consistent' : h('span', { class: 'is-warn' }, icon('warn', { size: 'sm' }), 'Reports a failure')] : null,
        ])),
        h('section', { class: 'band__col' }, h('h2', null, 'Readable here'), kv([
          ['Starts', idx.oldest ? timeEl(idx.oldest) : 'Nothing to read yet'],
          ['Events', formatCount(idx.events)],
          ['Before that', idx.history === 'complete' ? 'Nothing: this is everything on disk' : idx.history === 'unavailable' ? 'Not readable by the console' : 'On disk, read with aegismesh inspect'],
        ]), reach.why ? h('p', { class: 'note' }, reach.why) : null),
        h('section', { class: 'band__col' }, h('h2', null, 'This process'), kv([
          ['Instance', h('code', null, n.instance || '—')],
          ['Version', [`${v.version || '—'}, `, h('code', null, v.commit || 'unknown commit'), v.go ? `, ${v.go}` : '']],
          ['Started', n.started_at ? timeEl(n.started_at) : ''],
          ['Console', [h('code', null, con.listen || '—'), con.tls ? ' with TLS' : ' without TLS, loopback only']],
          ['Sign-ins last', formatDuration(con.session_ttl_seconds)],
          ctx.can?.('system.read') ? ['Components', link(href('settings', 'system'), 'Health of each part')] : null,
        ]))));
  },
};
