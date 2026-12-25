// Which addresses are not the internet's. A visit from the machine itself or
// from a private network reads very differently from one out of the blue, so
// the console marks them wherever a source is named. The same addresses are
// left out of indicator files by the server. Pure; a source key that is not
// an address has no scope.

// `brief` is for a log row, where the full words do not fit.
export const SCOPES = Object.freeze({
  loopback: { label: 'This machine', brief: 'Machine', title: 'A loopback address: the connection came from the machine AegisMesh runs on. A local test, a health check or a proxy in front of the decoy looks like this, and so does a process on that machine.' },
  private: { label: 'Private network', brief: 'Private', title: 'A private address: the connection came from inside a network, not from the internet. Which machine it is, only that network can say.' },
  link: { label: 'Local link', brief: 'Link', title: 'A link-local address: the connection came from the same network segment.' },
  shared: { label: 'Carrier network', brief: 'Carrier', title: 'A shared address (100.64.0.0/10): a provider’s or an overlay network’s own range, not one machine on the internet.' },
});

const v4 = (s) => {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
  const p = m && m.slice(1).map(Number);
  return p && p.every((n) => n <= 255) ? p : null;
};

function scope4([a, b]) {
  if (a === 127) return 'loopback';
  if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)) return 'private';
  if (a === 169 && b === 254) return 'link';
  if (a === 100 && b >= 64 && b <= 127) return 'shared';
  return '';
}

export function addressScope(source) {
  const s = String(source ?? '').trim().toLowerCase().replace(/^\[([0-9a-f:.]+)\]$/, '$1');
  const four = v4(s);
  if (four) return scope4(four);
  if (!s.includes(':') || !/^[0-9a-f:.]+$/.test(s)) return '';
  if (/^(0{1,4}:){7}0{0,3}1$/.test(s) || s === '::1') return 'loopback';
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(s);
  if (mapped) return v4(mapped[1]) ? scope4(v4(mapped[1])) : '';
  if (/^f[cd][0-9a-f]{2}:/.test(s)) return 'private';
  if (/^fe[89ab][0-9a-f]:/.test(s)) return 'link';
  return '';
}

export const scopeMeta = (source) => { const k = addressScope(source); return k ? { key: k, ...SCOPES[k] } : null; };
