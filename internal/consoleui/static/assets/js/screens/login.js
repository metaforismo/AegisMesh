import { h, svg, mount } from '../lib/dom.js';
import { ApiError, describeError } from '../lib/api.js';
import { banner } from '../ui/components.js';
import { icon, brandMark } from '../ui/icons.js';
import { signInOptions, loginErrorMessage, OIDC_LOGIN_PATH } from '../lib/auth.js';
import { organizationText } from '../ui/shell.js';
import { railPath, trackDash, markPath } from '../lib/track.js';

// The picture behind the sign-in form is the product's own drawing, empty of
// data: four lanes, and visits crossing them. A fixed sketch, not a report;
// it is hidden from assistive technology.
const LANES = [118, 346, 574, 802];
const VISITS = [
  { x1: 70, x2: 330, on: [0, 2], tone: 'quiet', texture: 'plain', weight: 1.5, cls: 'interaction', dy: -52 },
  { x1: 180, x2: 470, on: [1], tone: 'medium', texture: 'auto', weight: 2, cls: 'interaction', dy: -34 },
  { x1: 110, x2: 250, on: [3], tone: 'quiet', texture: 'person', weight: 1.5, cls: 'interaction', dy: 26 },
  { x1: 300, x2: 690, on: [0, 1, 3], tone: 'critical', texture: 'agent', weight: 3.5, cls: 'canary_invocation', dy: 14 },
  { x1: 410, x2: 640, on: [2], tone: 'quiet', texture: 'person', weight: 1.5, cls: 'interaction', dy: 32 },
  { x1: 560, x2: 800, on: [2, 3], tone: 'high', texture: 'plain', weight: 2.75, cls: 'correlation_signal', dy: -26 },
  { x1: 620, x2: 850, on: [0, 1], tone: 'quiet', texture: 'auto', weight: 1.5, cls: 'interaction', dy: -48 },
  { x1: 740, x2: 860, on: [1], tone: 'quiet', texture: 'plain', weight: 1.5, cls: 'interaction', dy: 46 },
];

function sketch() {
  const svgEl = svg('svg', { class: 'login__field', viewBox: '0 0 920 920', preserveAspectRatio: 'xMinYMid slice', 'aria-hidden': 'true', focusable: 'false' },
    LANES.map((y) => svg('rect', { class: 'field__lane', x: 0, y: y - 110, width: 1840, height: 220, rx: 4 })));
  for (const [i, v] of VISITS.entries()) {
    const ys = v.on.map((k) => LANES[k] + v.dy);
    const parts = [];
    if (ys.length > 1) parts.push(svg('path', { class: ['tline', 'tline--quiet', 'tline--stem'], d: `M${v.x1} ${ys[0]}V${ys[ys.length - 1]}` }));
    for (const y of ys) {
      const p = svg('path', { class: ['tline', `tline--${v.tone}`], d: railPath(v.x1, v.x2, y, { texture: v.texture, seed: 977 + i, amp: 2.4 }) });
      p.style.strokeWidth = String(v.weight);
      const dash = trackDash(v.texture, v.weight);
      if (dash) p.style.strokeDasharray = dash;
      parts.push(p, svg('path', { class: ['tmark', `tmark--${v.cls}`], d: markPath(v.cls, v.x2, y, 5) }));
    }
    svgEl.appendChild(svg('g', null, parts));
  }
  return svgEl;
}

// The key form. Collapsed behind "Use a key or token" when single
// sign-on is the primary way in. One field takes both kinds, because a
// colleague with a new API key has no other place to paste it.
function tokenForm({ api, onLogin, collapsed }) {
  const error = h('p', { class: 'field__error', role: 'alert', id: 'token-error' });
  const input = h('input', {
    class: ['input', 'input--mono'], id: 'token', name: 'token', type: 'password', autocomplete: 'off',
    spellcheck: 'false', required: true, 'aria-describedby': 'token-hint token-error', maxlength: 512,
  });
  const submit = h('button', { class: ['btn', collapsed ? '' : 'btn--primary', 'btn--block'], type: 'submit' }, 'Sign in');
  const setBusy = (busy) => {
    submit.disabled = busy;
    submit.replaceChildren(...(busy ? [h('span', { class: ['spinner', collapsed ? '' : 'spinner--inverse'], 'aria-hidden': 'true' }), 'Signing in…'] : ['Sign in']));
  };
  const form = h('form', { class: 'login__form', novalidate: true },
    h('div', { class: 'field' },
      h('label', { class: 'field__label', for: 'token' }, 'Key or token'),
      input,
      h('span', { class: 'field__hint', id: 'token-hint' }, 'Paste the API key a colleague gave you (it starts with ', h('code', null, 'amk_'), '), or the token ', h('code', null, 'aegismesh console token'), ' printed. It is not kept in the browser.')),
    error,
    submit);

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const token = input.value.trim();
    error.textContent = '';
    input.removeAttribute('aria-invalid');
    if (!token) {
      error.textContent = 'Paste your key or token.';
      input.setAttribute('aria-invalid', 'true');
      input.focus();
      return;
    }
    setBusy(true);
    try {
      const session = await api.login(token);
      input.value = '';
      onLogin(session);
    } catch (err) {
      input.setAttribute('aria-invalid', 'true');
      error.textContent = err instanceof ApiError && err.status === 401
        ? 'That was not accepted. Check that you pasted all of it, or ask whoever runs AegisMesh for a new key.'
        : describeError(err).detail;
      setBusy(false);
      input.focus();
    }
  });

  if (!collapsed) return { el: form, focus: () => input.focus() };
  const details = h('details', { class: 'login__alt' },
    h('summary', { class: 'login__alt-summary' }, icon('key', { size: 'sm' }), 'Use a key or token'),
    form);
  details.addEventListener('toggle', () => { if (details.open) input.focus(); });
  return { el: details, focus: () => {} };
}

// Single sign-on: a plain same-origin navigation. The server answers with a
// redirect to the identity provider; nothing is fetched by script.
function ssoButton(name) {
  const label = h('span', null, `Continue with ${name}`);
  const a = h('a', { class: ['btn', 'btn--primary', 'btn--block', 'login__sso'], href: OIDC_LOGIN_PATH }, icon('sign-in'), label);
  a.addEventListener('click', (e) => {
    if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    a.setAttribute('aria-disabled', 'true');
    a.classList.add('is-busy');
    label.textContent = `Redirecting to ${name}…`;
  });
  // Coming back with the browser's back button restores this page from the
  // back/forward cache: undo the busy state.
  window.addEventListener('pageshow', () => {
    a.removeAttribute('aria-disabled');
    a.classList.remove('is-busy');
    label.textContent = `Continue with ${name}`;
  }, { once: true });
  return a;
}

export default {
  title: 'Sign in',
  // loginError: a code from the OIDC callback redirect ('' when none). The
  // shell has already removed it from the address bar.
  render(root, { api, meta, notice, loginError = '', onLogin }) {
    const opts = signInOptions(meta);
    const parts = [];
    let focus = () => {};

    if (opts.oidc) {
      const sso = ssoButton(opts.displayName);
      parts.push(h('div', { class: 'login__sso-block' },
        sso,
        h('p', { class: 'field__hint' }, 'Single sign-on is experimental. You go to your identity provider and come back.')));
      focus = () => sso.focus();
    }
    if (opts.oidc && opts.token) parts.push(h('div', { class: 'login__divider', role: 'separator' }, h('span', null, 'or')));
    if (opts.token) {
      const t = tokenForm({ api, onLogin, collapsed: opts.collapseToken });
      parts.push(t.el);
      if (!opts.oidc) focus = t.focus;
    }
    if (opts.primary === 'none') {
      parts.push(banner('warn', 'No sign-in method is enabled',
        h('p', null, 'This console accepts neither keys and tokens nor single sign-on. An administrator can enable one in the ', h('code', null, 'console'), ' section of the AegisMesh configuration.')));
    }

    let errorBlock = null;
    if (loginError) {
      const m = loginErrorMessage(loginError, { tokenAvailable: opts.token });
      errorBlock = h('div', { role: 'alert', class: 'login__error' }, banner('warn', m.title, m.detail));
    }

    // Round 6: the organisation's name and its sign-in banner, from /meta.
    // Both are configuration text, shown as Text nodes (never markup), the
    // banner with its line breaks kept and nothing else interpreted.
    const org = organizationText(meta?.organization_name);
    const bannerText = typeof meta?.sign_in_banner === 'string' ? meta.sign_in_banner.trim().slice(0, 2000) : '';
    mount(root, h('main', { class: 'login', id: 'main' },
      h('div', { class: 'login__art' }, sketch()),
      h('div', { class: 'login__side' },
        h('div', { class: 'brand' }, brandMark(), h('span', { class: 'brand__word' }, 'AegisMesh')),
        h('div', { class: 'login__card' },
          h('h1', { id: 'page-title', tabindex: '-1' }, org ? `Sign in to ${org}` : 'Sign in to AegisMesh'),
          h('p', { class: 'login__what' }, 'AegisMesh runs decoys: fake services nobody should use. This console shows who came, and what they tried.'),
          bannerText ? h('section', { class: 'login__banner', 'aria-label': 'Notice from your organisation' }, h('p', null, bannerText)) : null,
          notice ? banner('info', null, notice) : null,
          errorBlock,
          parts),
        h('p', { class: 'login__foot' }, meta?.version ? `AegisMesh ${meta.version}, API ${meta.api_version || 'v1'}` : 'AegisMesh'))));
    focus();
  },
};
