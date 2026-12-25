// Posture (GET /posture): what should I fix first?
//
// The checks that need attention come first, numbered in the server's order,
// each with what to do. Accepted risk sits apart from them and from what
// looks right: accepting records a decision, it does not fix anything. A
// configuration review, not a security guarantee: "looks right" means the
// setting matches what the check looks for, nothing more.

import { h, mount } from '../lib/dom.js';
import { href } from '../lib/route.js';
import { postureGroups, postureCounts, docHref, plural, isMissingEndpoint, ACCEPT_PRESETS, ACCEPT_MAX_DAYS, acceptUntil, acceptUntilFromDate, validateAcceptReason, acceptPlan, acceptBlockedText, canRevokeAcceptance } from '../lib/insight.js';
import { formatDateTime } from '../lib/format.js';
import { permissionLabel } from '../lib/perms.js';
import { confirmAction, formField, choices, errorSummary, wireForm } from '../ui/settings-kit.js';
import { untilEl } from './settings-account.js';
import { pageHead, empty, timeEl, segmented, toast } from '../ui/components.js';
import { icon } from '../ui/icons.js';
import { olderServer } from './campaigns.js';

const ABOUT = [
  ['A review, not a guarantee', '“Looks right” means a setting matches what the check looks for. It says nothing about whether anyone can get in.'],
  ['Accepted risk', 'Someone decided to live with it until a date, and said why. It is still present: accepting changes nothing in the configuration, and the check needs attention again when the acceptance ends or is revoked.'],
  ['The same review from the command line', [h('code', null, 'aegismesh posture --config mesh.yaml')]],
];

function docLink(doc) {
  if (!doc) return null;
  const url = docHref(doc);
  return url ? h('a', { href: url }, 'How to', h('span', { class: 'visually-hidden' }, `: ${doc} (opens the project documentation)`)) : h('code', { class: 'note' }, doc);
}

const mark = (status) => h('span', { class: ['pstatus__mark', `pstatus__mark--${status.mark}`], 'aria-hidden': 'true' },
  status.mark === 'ok' ? icon('check', { size: 'xs' }) : status.mark === 'attention' ? '!' : status.mark === 'accepted' ? '–' : 'i');

// One lane per area, one mark per check: where the review is weak, at a
// glance. Every check is listed below, so the marks are a picture only.
function areaMap(groups) {
  return h('ul', { class: 'pmap', 'aria-label': 'The checks by area' }, groups.map((g) => h('li', { class: 'pmap__lane' },
    h('span', { class: 'pmap__name' }, g.label),
    h('span', { class: 'pmap__marks', 'aria-hidden': 'true' }, g.items.map((c) => h('span', { title: `${c.title}: ${c.status.label.toLowerCase()}` }, mark(c.status)))),
    h('span', { class: 'pmap__say' }, g.attention ? `${g.attention} to fix` : g.accepted ? `${g.accepted} accepted` : 'nothing to fix',
      h('span', { class: 'visually-hidden' }, `, of ${plural(g.items.length, 'check')}`)))));
}

function fixItem(c, actions) {
  return h('li', { class: 'pfix' },
    h('h3', { class: 'pfix__title' }, c.title),
    c.detail ? h('p', { class: 'pfix__seen' }, c.detail) : null,
    c.recommendation ? h('p', { class: 'pfix__do' }, h('strong', null, 'Do this: '), c.recommendation) : null,
    h('div', { class: 'pfix__foot' }, docLink(c.doc), c.id ? h('code', { class: 'note' }, c.id) : null, actions));
}

function acceptedItem(c, actions) {
  const a = c.accepted;
  return h('li', { class: 'pacc' },
    h('p', { class: 'pacc__title' }, mark(c.status), h('strong', null, c.title)),
    a ? h('p', null, a.reason ? `“${a.reason}”` : null) : null,
    a ? h('p', { class: 'note' }, 'Accepted by ', a.byName || a.by || 'unknown', a.until ? [' until ', h('time', { datetime: a.until, title: formatDateTime(a.until) }, formatDateTime(a.until)), ' (', untilEl(a.until), ')'] : null, '. Still present.') : null,
    h('details', { class: 'fold' }, h('summary', null, 'What was found'),
      c.detail ? h('p', null, c.detail) : null, c.recommendation ? h('p', null, h('strong', null, 'To fix it: '), c.recommendation) : null, h('p', null, docLink(c.doc))),
    actions ? h('div', { class: 'pacc__foot' }, actions) : null);
}

// A check that asks for nothing: its title, and the rest on request.
function quietItem(c) {
  const more = c.detail || c.recommendation || c.doc;
  const name = [mark(c.status), h('span', { class: 'pquiet__title' }, c.title, h('span', { class: 'visually-hidden' }, `, ${c.status.label.toLowerCase()}`))];
  return h('li', { class: 'pquiet' }, more
    ? h('details', null, h('summary', null, name),
      h('div', { class: 'pquiet__more' }, c.detail ? h('p', null, c.detail) : null, c.recommendation ? h('p', null, c.recommendation) : null,
        h('p', { class: 'pfix__foot' }, docLink(c.doc), c.id ? h('code', { class: 'note' }, c.id) : null)))
    : h('p', null, name));
}

// The accept-risk dialog: a required reason and an end date (30, 90 or 180
// days, or a date of your choosing, at most 180 days ahead). Resolves to
// true when the server accepted it.
function acceptDialog(ctx, c) {
  return new Promise((resolve) => {
    const summary = errorSummary();
    const reasonInput = h('textarea', { class: 'textarea', rows: 3, maxlength: 200 });
    const reason = formField({ label: 'Why is this acceptable for now?', control: reasonInput, hint: 'Required, at most 200 characters. Kept with the acceptance and in the audit trail.' });
    const dateInput = h('input', { class: 'input', type: 'date', autocomplete: 'off' });
    const dateField = formField({ label: 'End date (UTC)', control: dateInput, hint: `At most ${ACCEPT_MAX_DAYS} days ahead. The acceptance ends at 23:59:59 UTC that day.` });
    dateField.el.hidden = true;
    const ends = h('p', { class: ['field__hint', 'accept__ends'], role: 'status' });
    const until = choices({
      legend: 'Accept until', name: 'accept-until', compact: true, value: '90',
      options: [...ACCEPT_PRESETS.map((d) => [String(d), `${d} days`]), ['date', 'Choose a date']],
      onChange: (v) => { dateField.el.hidden = v !== 'date'; paintEnds(); if (v === 'date') dateInput.focus(); },
    });
    const untilValue = () => (until.value() === 'date' ? acceptUntilFromDate(dateInput.value) : { until: acceptUntil(Number(until.value())) });
    const paintEnds = () => {
      const r = untilValue();
      ends.textContent = r.until ? `Ends ${formatDateTime(r.until)}. Then the check needs attention again, unless it was fixed.` : '';
    };
    dateInput.addEventListener('input', paintEnds);
    paintEnds();
    const submit = h('button', { class: ['btn', 'btn--primary'], type: 'submit' }, 'Accept risk');
    const cancel = h('button', { class: 'btn', type: 'button' }, 'Cancel');
    const form = h('form', { method: 'dialog', novalidate: true });
    const titleId = `accept-${Math.random().toString(36).slice(2, 8)}`;
    const dialog = h('dialog', { class: ['dialog', 'dialog--wide'], 'aria-labelledby': titleId }, form);
    form.append(
      h('div', { class: 'dialog__head' }, h('h2', { id: titleId }, 'Accept this risk for a while')),
      h('div', { class: ['dialog__body', 'form'] },
        summary.el,
        h('dl', { class: 'confirm__target' }, h('dt', null, 'Check'), h('dd', null, h('code', null, c.id), ' ', c.title)),
        h('p', null, 'Accepting records that you know about it and why it is acceptable until a date. Nothing in the configuration changes, and the review keeps showing it, in its own group.'),
        reason.el, until.el, dateField.el, ends),
      h('div', { class: 'dialog__foot' }, cancel, submit));
    let ok = false;
    cancel.addEventListener('click', () => dialog.close());
    wireForm(form, {
      submit, busyLabel: 'Accepting…', summary,
      checks: [
        { field: reason, label: 'Reason', validate: () => validateAcceptReason(reasonInput.value) },
        { field: dateField, label: 'End date', validate: () => untilValue().error || '' },
      ],
      onSubmit: async () => {
        try {
          await ctx.api.acceptPosture(c.id, { reason: reasonInput.value.trim(), until: untilValue().until });
        } catch (err) {
          if (err?.status === 409 && !err.reason) throw Object.assign(new Error('This check no longer needs attention, so there is nothing to accept. Reload the review.'), { status: undefined });
          throw err;
        }
        ok = true;
        dialog.close();
      },
    });
    dialog.addEventListener('close', () => { resolve(ok); setTimeout(() => dialog.remove(), 220); });
    document.body.appendChild(dialog);
    dialog.showModal();
    reasonInput.focus();
  });
}

export default {
  title: 'Posture',
  async render(root, ctx) {
    let res;
    try {
      res = await ctx.api.posture({ signal: ctx.signal });
    } catch (err) {
      if (!isMissingEndpoint(err)) throw err;
      mount(root, pageHead({ title: 'No review from this server', about: ABOUT }), olderServer('a posture review',
        'The review arrives with a newer AegisMesh server. Until then, the same checks are a manual read of the configuration; aegismesh doctor validates it.',
        h('code', { class: 'cmd' }, 'aegismesh doctor --config mesh.yaml')));
      return;
    }
    const only = ctx.route.query.show === 'attention';
    const counts = postureCounts(res);
    const { groups, attention: raised, accepted, total } = postureGroups(res?.checks);
    // "Fix first" asks for something. A check that raises its hand without
    // saying what to do is worth reading, and stands apart.
    const attention = raised.filter((c) => c.recommendation);
    const known = raised.filter((c) => !c.recommendation);
    // Accepted risk (round 6): offered where the server reports `accepted`
    // on its checks and the role may change settings.
    const supports = (res?.checks || []).some((c) => c && 'accepted' in c);
    const permitted = ctx.can('settings.manage');
    // Where the server says whether each check can be accepted
    // (`acceptable`), the button follows it; otherwise the permission.
    const plan = acceptPlan(attention, { permitted });
    const why = (code) => acceptBlockedText(code, permissionLabel('settings.manage'));
    const acceptBtn = (c) => {
      if (!plan.offer(c)) {
        const code = plan.perCheck(c);
        return code ? h('span', { class: 'note' }, why(code)) : null;
      }
      const b = h('button', { class: ['btn', 'btn--sm'], type: 'button' }, 'Accept risk…');
      b.addEventListener('click', async () => {
        // A risk is accepted as it is described. If what the check found has
        // changed since the page was drawn, it has to be read again first.
        if (ctx.api.postureNow) {
          let now;
          try {
            now = postureGroups((await ctx.api.postureNow({ signal: ctx.signal }))?.checks).attention.find((x) => x.id === c.id);
          } catch (err) {
            if (err?.name !== 'AbortError') toast('error', 'The review could not be read as it is now, so nothing was accepted. Try again.');
            return;
          }
          if (!now || now.title !== c.title || now.detail !== c.detail) {
            toast('error', now ? `What ${c.id} found has changed. Read it again before accepting it.` : `${c.id} no longer needs attention.`);
            ctx.api.forgetReads?.();
            ctx.rerender();
            return;
          }
        }
        if (await acceptDialog(ctx, c)) {
          toast('ok', `${c.id} is accepted as a known risk. It stays listed under Accepted risk.`);
          ctx.rerender();
        } else b.focus();
      });
      return b;
    };
    const revokeBtn = (c) => {
      if (!canRevokeAcceptance(c, supports && permitted)) return null;
      const b = h('button', { class: ['btn', 'btn--sm'], type: 'button' }, 'Revoke acceptance');
      b.addEventListener('click', async () => {
        const done = await confirmAction({
          title: `Revoke the acceptance of ${c.id}?`,
          consequence: 'The check goes back to Needs attention now. The configuration does not change; the revocation is recorded in the audit trail.',
          targetLabel: 'Check', target: `${c.id} · ${c.title}`,
          danger: false, confirmLabel: 'Revoke acceptance',
          onConfirm: () => ctx.api.unacceptPosture(c.id),
        });
        if (!done) { b.focus(); return; }
        toast('ok', `${c.id} needs attention again.`);
        ctx.rerender();
      });
      return b;
    };
    ctx.tools?.(segmented({
      label: 'Show', value: only ? 'attention' : 'all',
      options: [['all', 'All checks'], ['attention', 'To fix']],
      onChange: (v) => ctx.navigate(href('posture', { show: v === 'attention' ? 'attention' : '' })),
    }));

    const about = [
      ...ABOUT,
      typeof res?.disclaimer === 'string' && res.disclaimer ? ['The server’s own words', res.disclaimer] : null,
      plan.once ? ['Accepting a risk here', why(plan.once)] : null,
      ['Changing the configuration', 'The console cannot edit it. Change the file and restart, then reload this page.'],
    ].filter(Boolean);
    const fixes = Math.max(0, counts.attention - known.length);
    const more = accepted.length ? `, ${counts.accepted} accepted` : '';
    const rest = groups.map((g) => ({ ...g, items: g.items.filter((c) => c.status.key !== 'attention' && c.status.key !== 'accepted') })).filter((g) => g.items.length);

    mount(root,
      pageHead({
        title: !total ? 'The server returned no checks' : fixes ? `${plural(fixes, 'thing')} to fix${more}` : `Nothing needs attention${more}`,
        lead: [
          total ? `${counts.ok} of ${plural(total, 'check')} look right. ` : null,
          h('span', { class: 'page-head__qual' }, res?.scope === 'evidence_only' ? 'Evidence only: this tenant has no local configuration to review. ' : null,
            'A configuration review, not a security guarantee.', res?.generated_at ? [' Read ', timeEl(res.generated_at, { relative: true }), '.'] : null)],
        about,
      }),
      total ? areaMap(groups) : null,
      h('div', { class: accepted.length && !only ? 'story-layout' : 'pone' },
        h('section', { class: 'area', 'aria-labelledby': 'fix-title' },
          h('div', { class: 'area__head' }, h('h2', { id: 'fix-title' }, 'Fix first')),
          attention.length
            ? [plan.once ? h('p', { class: 'note' }, why(plan.once)) : null, h('ol', { class: 'pfixes' }, attention.map((c) => fixItem(c, acceptBtn(c))))]
            : empty('Nothing needs attention', accepted.length ? 'What is left was accepted as a known risk. Accepted is not fixed: it is still present.' : 'The settings match what the checks look for. That is not proof of safety.', null, { icon: 'shield' })),
        accepted.length && !only ? h('section', { class: ['story-side', 'paccs'], 'aria-labelledby': 'acc-title' },
          h('h2', { id: 'acc-title' }, 'Accepted, still present'),
          h('ul', null, accepted.map((c) => acceptedItem(c, revokeBtn(c))))) : null),
      known.length && !only ? h('section', { 'aria-labelledby': 'known-title', class: 'prest' }, h('h2', { id: 'known-title' }, 'Worth knowing, nothing to fix'), h('ul', { class: 'pquiets' }, known.map(quietItem))) : null,
      only || !rest.length ? null : h('section', { 'aria-labelledby': 'rest-title', class: 'prest' },
        h('h2', { id: 'rest-title' }, attention.length || accepted.length ? 'The rest asks for nothing' : 'What was checked'),
        h('div', { class: ['band', 'band--flush'] }, rest.map((g) => h('section', { class: 'band__col', 'aria-label': g.label },
          h('h3', null, g.label), h('ul', { class: 'pquiets' }, g.items.map(quietItem)))))),
      only && total > attention.length ? h('p', { class: 'note' }, `${plural(total - attention.length, 'other check')} hidden. `, h('a', { href: href('posture') }, 'Show all')) : null);
  },
};
