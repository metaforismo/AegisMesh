// Motion helpers shared by the shell, the popovers and the toasts. Pure
// functions, no DOM: the callers measure and write through CSSOM (allowed by
// style-src 'self'; no style attributes). The rules live in
// docs/design-system.md, "Motion"; the tokens in tokens.css.

// The minimum time a skeleton stays once it has appeared, so a screen that
// resolves just after the grace period does not flash a skeleton for one
// frame. Shorter than any perceptible wait it adds.
export const SKELETON_MIN_MS = 200;

// How long to keep a skeleton that appeared at `shownAt` before swapping in
// the content at `now`. 0 when no skeleton was shown.
export function skeletonHold(shownAt, now, min = SKELETON_MIN_MS) {
  if (!Number.isFinite(shownAt) || !Number.isFinite(now)) return 0;
  return Math.max(0, Math.round(min - (now - shownAt)));
}

const px = (n) => `${Math.round(Math.max(0, n))}px`;

// transform-origin for a popover placed under its trigger, so it grows out
// of the control that opened it. `anchor` says which edge of the popover is
// fixed in place: 'right' (top-bar menus, the bell: right edge pinned at
// `edge` px from the viewport's left) or 'left' (tips: left edge at `edge`).
// `center` is the trigger's horizontal centre in viewport px. `width` (the
// popover's, when known) clamps a 'left' origin inside the box. The vertical
// origin is the top edge: every popover opens downward.
export function popoverOrigin({ anchor = 'right', edge, center, width } = {}) {
  if (!Number.isFinite(edge) || !Number.isFinite(center)) return anchor === 'left' ? 'top left' : 'top right';
  if (anchor === 'left') {
    const x = center - edge;
    return `${px(Number.isFinite(width) ? Math.min(x, width) : x)} 0`;
  }
  return `calc(100% - ${px(edge - center)}) 0`;
}

// FLIP offsets for siblings that change place when one item leaves a stack:
// before (top px per id) minus after. Items that did not move, or appear only
// on one side, are left out, so nothing animates for nothing.
export function flipOffsets(before, after) {
  const out = new Map();
  for (const [id, top] of before) {
    if (!after.has(id)) continue;
    const dy = Math.round(top - after.get(id));
    if (dy !== 0) out.set(id, dy);
  }
  return out;
}
