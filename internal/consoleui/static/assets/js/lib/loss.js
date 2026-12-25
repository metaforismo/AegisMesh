// What this node has failed to keep, from GET /node (ADR-0028). Pure.
//
// `storage.disk_low`: free space is under storage.min_free_bytes. While it
// holds the node refuses ordinary events; canary, planted-credential and
// high or critical events are still written. `bus.dropped_by_class` splits
// the drops since the process started: `low_shed` (ordinary, refused for the
// disk), `low` (ordinary, the queue was full) and `high_value` (important,
// both queues were full). An older server sends only the total.

import { formatCount } from './format.js';

const n = (v) => (Number.isFinite(Number(v)) && Number(v) > 0 ? Math.floor(Number(v)) : 0);

export function evidenceLoss(node) {
  const by = node?.bus?.dropped_by_class;
  const split = Boolean(by && typeof by === 'object');
  const important = split ? n(by.high_value) : 0;
  const full = split ? n(by.low) : 0;
  const shed = split ? n(by.low_shed) : 0;
  const total = Math.max(n(node?.bus?.dropped_events), important + full + shed);
  const diskLow = node?.storage?.disk_low === true;
  return {
    diskLow, split, important, full, shed, ordinary: full + shed, total,
    // now: being lost as you read. past: some was lost since the start.
    state: diskLow ? 'now' : total ? 'past' : 'none',
  };
}

const events = (count, kind = '') => `${formatCount(count)} ${kind ? `${kind} ` : ''}event${count === 1 ? '' : 's'}`;

// The line above every screen while evidence is being lost, or after some
// was. Null when nothing was. `key` changes when there is more to say, so a
// dismissed line about the past comes back when the count grows.
export function lossNotice(node) {
  const l = evidenceLoss(node);
  if (l.state === 'none') return null;
  if (l.diskLow) {
    return {
      level: 'now', key: 'now',
      title: 'The disk is low, so ordinary events are being discarded.',
      detail: `Decoy tool calls, planted credentials and high-severity events are still kept.${l.shed ? ` ${formatCount(l.shed)} discarded so far.` : ''}`,
    };
  }
  return {
    level: l.important ? 'important' : 'past', key: `past:${l.total}:${l.important}`,
    title: l.important ? `${events(l.important, 'important')} could not be kept since this node started.` : `${events(l.total)} could not be kept since this node started.`,
    detail: 'Counts and visits leave them out.',
  };
}
