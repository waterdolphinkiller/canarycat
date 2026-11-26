/**
 * CanaryCat v7.0 — Expression & Fragment Reassembly Folder
 * Reassembles split string concatenations ("CA" + "NARY"), array joins (["C","A"].join("")),
 * multiline continuations, and JSON/KV fragment arrays before 14-way decoding & semantic analysis.
 */

export function foldFragments(rawInput) {
  const input = String(rawInput || '');
  if (!input || input.length > 200_000) return { folded: input, changed: false, techniques: [] };

  let current = input;
  const techniques = [];

  // 1. Line-continuation backslash folding (e.g. "CANARY-\nKEY")
  const lineFolded = current.replace(/\\\r?\n\s*/g, '');
  if (lineFolded !== current) {
    current = lineFolded;
    techniques.push('line_continuation');
  }

  // 2. Quoted string concatenation folding: "abc" + "def" or 'abc' . 'def' (multi-pass up to 6 rounds)
  let concatPass = current;
  for (let i = 0; i < 6; i++) {
    const next = concatPass.replace(/(["'`])([^"'`\r\n]{1,64})\1\s*(?:\+|\.)\s*(["'`])([^"'`\r\n]{1,64})\3/g, '"$2$4"');
    if (next === concatPass) break;
    concatPass = next;
  }
  // Unwrap quotes around newly joined long tokens so decoders match the raw token directly
  const unwrappedConcat = concatPass.replace(/"([A-Za-z0-9_+/=-]{8,})"/g, '$1');
  if (unwrappedConcat !== current) {
    current = unwrappedConcat;
    techniques.push('string_concat_fold');
  }

  // 3. Array join folding: ["C","A","N","A","R","Y"].join("") or ['a','b'].join('')
  const arrayFolded = current.replace(/\[((?:\s*["'][^"'\r\n]{1,32}["']\s*,?){2,32})\]\s*\.join\(\s*["']([^"']{0,4})["']\s*\)/g, (_, items, sep) => {
    const parts = [];
    const rx = /["']([^"'\r\n]{1,32})["']/g;
    let m;
    while ((m = rx.exec(items)) !== null) parts.push(m[1]);
    return parts.join(sep);
  });
  if (arrayFolded !== current) {
    current = arrayFolded;
    techniques.push('array_join_fold');
  }

  return {
    folded: current,
    changed: current !== input,
    techniques
  };
}
