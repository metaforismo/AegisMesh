// A small CSS reader for the motion tests: comments stripped, nested blocks
// walked, each style rule reported with the chain of at-rules around it.
// Enough for the console's own hand-written stylesheets (no strings with
// braces, no escaped braces); not a general CSS parser.

export function stripComments(css) {
  return css.replace(/\/\*[\s\S]*?\*\//g, '');
}

function declarations(body) {
  const out = [];
  for (const part of body.split(';')) {
    const i = part.indexOf(':');
    if (i < 0) continue;
    const prop = part.slice(0, i).trim().toLowerCase();
    const value = part.slice(i + 1).trim();
    if (prop && !prop.includes('{')) out.push({ prop, value });
  }
  return out;
}

// Returns [{ selector, context: ['@media …', '@keyframes x', …], decls }].
export function rules(css) {
  const src = stripComments(css);
  const out = [];
  const walk = (text, context) => {
    let i = 0;
    while (i < text.length) {
      const open = text.indexOf('{', i);
      if (open < 0) break;
      const prelude = text.slice(i, open).trim();
      // The matching close brace.
      let depth = 1;
      let j = open + 1;
      for (; j < text.length && depth; j++) {
        if (text[j] === '{') depth++;
        else if (text[j] === '}') depth--;
      }
      const body = text.slice(open + 1, j - 1);
      // Declarations before a nested block belong to the outer rule, so a
      // prelude never starts with leftovers like "a: b;".
      const head = prelude.slice(prelude.lastIndexOf(';') + 1).trim();
      if (head.startsWith('@')) {
        walk(body, [...context, head.replace(/\s+/g, ' ')]);
      } else if (/[{}]/.test(body) || /\{/.test(body)) {
        walk(body, [...context, head]);
      } else {
        out.push({ selector: head.replace(/\s+/g, ' '), context, decls: declarations(body) });
      }
      i = j;
    }
  };
  walk(src, []);
  return out;
}

// Split a comma list at the top level only (not inside parentheses).
export function splitTop(value) {
  const parts = [];
  let depth = 0;
  let cur = '';
  for (const ch of value) {
    if (ch === '(') depth++;
    if (ch === ')') depth--;
    if (ch === ',' && depth === 0) {
      parts.push(cur.trim());
      cur = '';
    } else {
      cur += ch;
    }
  }
  if (cur.trim()) parts.push(cur.trim());
  return parts;
}
