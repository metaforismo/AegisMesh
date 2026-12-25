// Save an authenticated API attachment (report or indicators) as a file.
//
// The request goes through the console's API client (session cookie, same
// origin; these are GETs, so no CSRF token is involved). The file is called
// what the export plan of the same scope called it, when that is a name the
// console would have given (fixed words, the ending of its kind); else one of
// the fixed names here. Content-Disposition is never read. The object URL is
// revoked once the browser has the file.

export const DOWNLOAD_NAMES = Object.freeze({
  stix: 'aegismesh-indicators.json',
  csv: 'aegismesh-indicators.csv',
  txt: 'aegismesh-indicators.txt',
  report: 'aegismesh-observation-report.md',
  // Local SIEM event files (GET /export/events), the server's fixed names.
  cef: 'aegismesh-events-cef.log',
  'syslog-rfc5424': 'aegismesh-events-syslog-rfc5424.log',
  'otlp-json': 'aegismesh-events-otlp-json.json',
  ecs: 'aegismesh-events-ecs.ndjson',
  // The audit chain export (GET /admin/audit/export), admin only.
  'audit-jsonl': 'aegismesh-audit.jsonl',
  'audit-csv': 'aegismesh-audit.csv',
});

// `planned` when it is a plain name of ours for this kind, else the fixed one.
export function fileName(kind, planned = '') {
  const fixed = DOWNLOAD_NAMES[kind];
  if (!fixed) throw new Error('unknown download kind');
  const ending = fixed.slice(fixed.lastIndexOf('.'));
  return typeof planned === 'string' && planned.length <= 160 && planned.endsWith(ending) && /^aegismesh-[a-z0-9]+(?:-[a-z0-9]+)*\.[a-z]+$/.test(planned) ? planned : fixed;
}

const int = (v) => {
  if (v === null) return null; // a header that was not sent is not a zero
  const n = Number(v);
  return Number.isInteger(n) && n >= 0 ? n : null;
};

// The server's reasons for leaving addresses out ("loopback 1, private 2"),
// in words. Anything that is not that shape is dropped.
const REASONS = { loopback: 'of this machine', private: 'on private networks', link_local: 'on the local link', shared_address_space: 'in shared carrier ranges', multicast: 'for multicast', unspecified: 'unspecified', reserved: 'in reserved ranges' };
export function exclusionWords(text) {
  const parts = String(text ?? '').split(',').map((x) => /^\s*([a-z][a-z_]{1,30}) (\d{1,9})\s*$/.exec(x)).filter(Boolean);
  return parts.map(([, why, n]) => reasonText(why, n)).join(', ');
}
const reasonText = (why, n) => `${n} ${Object.hasOwn(REASONS, why) ? REASONS[why] : `(${why.replace(/_/g, ' ')})`}`;
// The same from the counts of an export plan: { loopback: 1 }.
export const reasonWords = (counts) => Object.entries(counts || {}).filter(([why, n]) => /^[a-z][a-z_]{1,30}$/.test(why) && Number.isInteger(n) && n > 0).map(([why, n]) => reasonText(why, n)).join(', ');

// The bounds and skip counts the server attaches to every download.
export function downloadFacts(headers) {
  const get = (k) => headers?.get?.(k) ?? null;
  return {
    indicators: int(get('X-AegisMesh-Indicators')),
    excludedSources: int(get('X-AegisMesh-Excluded-Addresses')),
    excludedReasons: get('X-AegisMesh-Excluded-Reasons') || '',
    caseUnavailable: int(get('X-AegisMesh-Case-Unavailable-Events')),
    skippedSources: int(get('X-AegisMesh-Skipped-Non-IP-Sources')),
    skippedEvents: int(get('X-AegisMesh-Skipped-Non-IP-Events')),
    scanned: int(get('X-AegisMesh-Scanned-Events')),
    scanLimit: int(get('X-AegisMesh-Scan-Limit')),
    truncated: get('X-AegisMesh-Scan-Truncated') === 'true',
    // Round 12: what the file covers. `complete` is null from a server that
    // does not say.
    complete: { true: true, false: false }[get('X-AegisMesh-Complete')] ?? null,
    coversSince: get('X-AegisMesh-Covers-Since') || '',
    sourceKeys: int(get('X-AegisMesh-Source-Keys')),
    undecided: int(get('X-AegisMesh-Undecided-Addresses')),
    fromMemory: int(get('X-AegisMesh-Indicators-From-Memory')),
    history: ['complete', 'truncated', 'unavailable'].includes(get('X-AegisMesh-Index-History')) ? get('X-AegisMesh-Index-History') : '',
  };
}

export async function saveResponse(res, kind, planned = '') {
  const name = fileName(kind, planned);
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  a.hidden = true;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 30000);
  return { name, bytes: blob.size, ...downloadFacts(res.headers) };
}
