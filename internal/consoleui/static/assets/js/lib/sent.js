// What a visitor sent in one event, out of the stored envelope: how the
// client named itself, the prompt, the arguments of a tool call, the body.
// Pure; every `text` is received and has to be shown as evidence.

const MAX = 4000;
const PIECES = 40;
const said = (v) => (typeof v === 'string' && v.trim() ? v.slice(0, MAX) : '');

// The words of a chat or completion request. A body the decoy cut is no
// JSON any more: then there is no prompt to tell from the rest of it.
export function promptOf(body) {
  let j;
  try { j = JSON.parse(body); } catch { return ''; }
  if (!j || typeof j !== 'object' || Array.isArray(j)) return '';
  const out = [];
  const add = (role, content) => {
    if (out.length >= PIECES) return;
    if (Array.isArray(content)) { for (const c of content) add(role, typeof c === 'string' ? c : c?.text ?? c?.content); return; }
    if (said(content)) out.push(role ? `${role}: ${content}` : content);
  };
  const list = (v) => { for (const m of v) if (m && typeof m === 'object') add(said(m.role).slice(0, 40), m.content); else add('', m); };
  add('system', j.system);
  if (Array.isArray(j.messages)) list(j.messages);
  add('', j.prompt);
  if (Array.isArray(j.input)) list(j.input); else add('', j.input);
  return out.join('\n').slice(0, MAX);
}

// [{ key, label, text, note }], in reading order. `shown` is the line the
// panel already carries: what it says in full is not said twice.
export function sentParts(envelope, shown = '') {
  const o = envelope?.observation;
  if (!o || typeof o !== 'object' || envelope.classification === 'correlation_signal') return [];
  const out = [];
  const add = (key, label, value, note = '') => { const text = said(value); if (text) out.push({ key, label, text, note }); };
  add('client', 'Called itself', o.user_agent || o.client_version_preview, o.client_version_truncated ? 'Cut by the decoy.' : '');
  const cut = o.body_truncated ? 'Cut by the decoy.' : '';
  const prompt = promptOf(said(o.body_preview) ? o.body_preview : '');
  if (prompt) add('prompt', 'Prompt', prompt, cut); else add('body', 'Body', o.body_preview, cut);
  if (said(o.args_preview).trim() !== '{}') add('arguments', 'Tool arguments', o.args_preview, Number(o.args_length) > String(o.args_preview ?? '').length ? 'Cut by the decoy.' : '');
  if (!String(shown).includes(String(o.last_line_preview ?? ''))) add('line', 'Last line sent', o.last_line_preview);
  return out;
}
