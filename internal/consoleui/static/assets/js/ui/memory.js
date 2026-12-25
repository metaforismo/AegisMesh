// "Seen before" and "First visit since Dec 18" beside a visitor, with a mark
// that says the same without words: one stroke, or one after others.

import { h, svg } from '../lib/dom.js';

const MARKS = { first: [[13, 1, 11]], before: [[2, 5, 11], [6, 5, 11], [13, 1, 11]] };

// `words` comes from lib/memory.js; null (nothing can be said) draws nothing.
export function seenNote(words) {
  if (!words) return null;
  return h('span', { class: ['seen', `seen--${words.key}`] },
    svg('svg', { class: 'seen__mark', width: 16, height: 12, viewBox: '0 0 16 12', 'aria-hidden': 'true', focusable: 'false' },
      MARKS[words.key].map(([x, y1, y2]) => svg('line', { x1: x, x2: x, y1, y2 }))),
    words.text);
}
