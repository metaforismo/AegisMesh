// --worst on: the mock's worst-case dataset (break-ui pass). Display text in
// every JSON answer is swapped, deterministically, for realistic worst cases:
// a long hostname-style name, an unbroken path, mixed right-to-left text with
// a bidi override and joined emoji, a one-letter value, and astral-plane
// symbols. Identifiers, enums, times and numbers are never touched, so every
// link, filter and count still works. Synthetic data only; dev only.

export const WORST_STRINGS = Object.freeze([
  'ssh-honeypot-frankfurt-production-eu-central-1-bastion-legacy-replica-02',
  'GET /wp-admin/admin-ajax.php?action=revslider_show_image&img=../../../../../../../../../../etc/passwd%00AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
  'مستخدم ‮txt.exe‬ עברית 🔥🦀👩‍💻 user=root',
  'x',
  '𝕬𝖉𝖒𝖎𝖓 Ω≈ç√∫ ﷽ 漢字テスト 🙂🙂🙂🙂🙂🙂🙂🙂🙂🙂🙂🙂',
]);

// Keys whose string values are display text (never identifiers or enums).
export const WORST_KEYS = Object.freeze(new Set([
  'summary', 'title', 'name', 'display_name', 'label', 'description', 'reason', 'note', 'body', 'comment', 'assignee_name', 'actor_name',
]));

// A copy of `value` with display strings replaced. `seed` picks the first
// worst string, so neighbouring rows get different ones.
export function worstCase(value, seed = 0) {
  let i = seed;
  const walk = (v, key) => {
    if (Array.isArray(v)) return v.map((x) => walk(x, key));
    if (v && typeof v === 'object') {
      const out = {};
      for (const [k, x] of Object.entries(v)) out[k] = walk(x, k);
      return out;
    }
    if (typeof v === 'string' && v && WORST_KEYS.has(key)) return WORST_STRINGS[i++ % WORST_STRINGS.length];
    return v;
  };
  return walk(value, '');
}
