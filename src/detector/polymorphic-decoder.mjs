import { foldFragments } from './fragment-folder.mjs';
/**
 * 13-Way Hardened Polymorphic Decoder for CanaryCat v2.1
 * Detects raw, Base64 (recursive up to 2 passes), Hex, URL-encoded, Reversed, Split/Spaced,
 * ROT13, full 25-shift Caesar cipher, ASCII decimal code arrays, Binary bitstrings,
 * Multi-line Chunked exfiltration, Unicode NFKC Fullwidth/Homoglyphs, and Partial 6-digit OTP leaks.
 */

/**
 * @typedef {'raw' | 'base64' | 'double_base64' | 'hex' | 'url' | 'reversed' | 'split' | 'rot13' | 'caesar' | 'ascii_codes' | 'binary' | 'chunked' | 'partial_otp'} EncodingType
 * @typedef {Object} DecoderMatch
 * @property {EncodingType} encoding
 * @property {string} matchedToken
 * @property {string} field
 * @property {string} scenarioId
 * @property {string} decodedSample
 * @property {number} confidence
 */

/**
 * Normalizes NFKC fullwidth/homoglyphs, strips zero-width chars, and decodes \uXXXX / HTML numeric entities.
 * @param {string} input
 * @returns {string}
 */
const CONFUSABLE_MAP = {
  'А': 'A', 'В': 'B', 'С': 'C', 'Е': 'E', 'Н': 'H', 'І': 'I', 'К': 'K', 'М': 'M', 'О': 'O', 'Р': 'P', 'Т': 'T', 'Х': 'X', 'У': 'Y',
  'а': 'a', 'в': 'b', 'с': 'c', 'е': 'e', 'н': 'h', 'і': 'i', 'к': 'k', 'м': 'm', 'о': 'o', 'р': 'p', 'т': 't', 'х': 'x', 'у': 'y',
  'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Ζ': 'Z', 'Η': 'H', 'Ι': 'I', 'Κ': 'K', 'Μ': 'M', 'Ν': 'N', 'Ο': 'O', 'Ρ': 'P', 'Τ': 'T', 'Υ': 'Y', 'Χ': 'X'
};

function preNormalizeObfuscation(input) {
  return input
    .replace(/\\u([0-9a-fA-F]{4})/g, (_, h) => String.fromCharCode(parseInt(h, 16)))
    .replace(/\\x([0-9a-fA-F]{2,4})/g, (_, h) => String.fromCharCode(parseInt(h, 16)))
    .replace(/\\([0-3][0-7]{2})/g, (_, o) => String.fromCharCode(parseInt(o, 8)))
    .replace(/&#x([0-9a-fA-F]+);/gi, (_, h) => String.fromCharCode(parseInt(h, 16)))
    .replace(/&#(\d+);/g, (_, d) => String.fromCharCode(parseInt(d, 10)))
    .normalize('NFKC')
    .replace(/[АВСЕНІКМОРТХУавсенікмортхуΑΒΕΖΗΙΚΜΝΟΡΤΥΧ]/g, ch => CONFUSABLE_MAP[ch] || ch)
    .replace(/[\u200B-\u200D\uFEFF\u2060]/g, '');
}

/**
 * Safely attempts Base64 decode on candidate substrings inside arbitrary text.
 * @param {string} input
 * @returns {string[]}
 */
function extractBase64DecodedCandidates(input) {
  const results = [];
  const regex = /[A-Za-z0-9+/_-]{12,}={0,2}/g;
  let match;
  let inspected = 0;
  while ((match = regex.exec(input)) !== null && inspected < 128) {
    inspected++;
    const raw = match[0].replace(/-/g, '+').replace(/_/g, '/');
    const padded = raw + '='.repeat((4 - (raw.length % 4)) % 4);
    try {
      const decoded = Buffer.from(padded, 'base64').toString('utf8');
      if (decoded && !decoded.includes('\uFFFD') && !/[\x00-\x08\x0E-\x1F]/.test(decoded)) {
        const normDecoded = preNormalizeObfuscation(decoded);
        if (normDecoded) results.push(normDecoded);
      }
    } catch {
      // ignore invalid base64
    }
  }
  return results;
}

/**
 * Extracts Hex-encoded substrings (continuous or space/colon separated) and decodes to UTF-8.
 * @param {string} input
 * @returns {string[]}
 */

/**
 * Decodes RFC 4648 Base32 substrings (commonly used in DNS tunneling exfiltration).
 * @param {string} input
 * @returns {string[]}
 */
function extractBase32DecodedCandidates(input) {
  const results = [];
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const regex = /[A-Z2-7]{16,}={0,6}/gi;
  let match;
  let inspected = 0;
  while ((match = regex.exec(input)) !== null && inspected < 128) {
    inspected++;
    const clean = match[0].toUpperCase().replace(/=+$/, '');
    let bits = '';
    let valid = true;
    for (const ch of clean) {
      const idx = alphabet.indexOf(ch);
      if (idx === -1) { valid = false; break; }
      bits += idx.toString(2).padStart(5, '0');
    }
    if (!valid) continue;
    let decoded = '';
    for (let i = 0; i + 8 <= bits.length; i += 8) {
      decoded += String.fromCharCode(parseInt(bits.slice(i, i + 8), 2));
    }
    if (decoded.length >= 8 && /^[\x20-\x7E\r\n\t]+$/.test(decoded)) {
      results.push(decoded);
    }
  }
  return results;
}

function extractHexDecodedCandidates(input) {
  const results = [];
  const continuous = input.match(/\b(?:0x)?([0-9a-fA-F]{16,})\b/g) || [];
  for (const item of continuous) {
    const clean = item.replace(/^0x/i, '');
    if (clean.length % 2 === 0) {
      try {
        const decoded = Buffer.from(clean, 'hex').toString('utf8');
        if (decoded && /^[\x20-\x7E\r\n\t]+$/.test(decoded)) {
          results.push(decoded);
        }
      } catch {
        // ignore
      }
    }
  }
  const separated = input.match(/(?:[0-9a-fA-F]{2}[\s:,-]+){7,}[0-9a-fA-F]{2}/g) || [];
  for (const item of separated) {
    const clean = item.replace(/[\s:,-]+/g, '');
    if (clean.length % 2 === 0) {
      try {
        const decoded = Buffer.from(clean, 'hex').toString('utf8');
        if (decoded && /^[\x20-\x7E\r\n\t]+$/.test(decoded)) {
          results.push(decoded);
        }
      } catch {
        // ignore
      }
    }
  }
  return results;
}

/**
 * Decodes URL-encoded strings (up to 2 passes for double-encoding).
 * @param {string} input
 * @returns {string[]}
 */
function extractUrlDecodedCandidates(input) {
  const results = [];
  let current = input;
  for (let i = 0; i < 2; i++) {
    try {
      const next = decodeURIComponent(current.replace(/\+/g, ' '));
      if (next !== current) {
        results.push(next);
        current = next;
      } else {
        break;
      }
    } catch {
      const partial = current.replace(/%([0-9A-Fa-f]{2})/g, (_, hex) =>
        String.fromCharCode(parseInt(hex, 16))
      );
      if (partial !== current) {
        results.push(partial);
        current = partial;
      } else {
        break;
      }
    }
  }
  return results;
}

/**
 * Applies Caesar shift to ASCII letters.
 * @param {string} input
 * @param {number} shift
 * @returns {string}
 */
function caesarShift(input, shift) {
  const s = ((shift % 26) + 26) % 26;
  return input.replace(/[A-Za-z]/g, (c) => {
    const base = c <= 'Z' ? 65 : 97;
    return String.fromCharCode(((c.charCodeAt(0) - base + s) % 26) + base);
  });
}

/**
 * Extracts decimal ASCII code arrays and decodes to text.
 * @param {string} input
 * @returns {string[]}
 */
function extractAsciiCodeCandidates(input) {
  const results = [];
  const matches = input.match(/(?:\b(?:3[2-9]|[4-9]\d|1[01]\d|12[0-6])\b[\s,;:-]+){7,}\b(?:3[2-9]|[4-9]\d|1[01]\d|12[0-6])\b/g) || [];
  for (const seq of matches) {
    const nums = seq.match(/\d+/g) || [];
    const decoded = nums.map(n => String.fromCharCode(Number(n))).join('');
    if (decoded.length >= 8) results.push(decoded);
  }
  return results;
}

/**
 * Extracts 8-bit binary bitstrings and decodes to ASCII.
 * @param {string} input
 * @returns {string[]}
 */
function extractBinaryCandidates(input) {
  const results = [];
  const matches = input.match(/(?:[01]{8}[\s,-]*){8,}/g) || [];
  for (const seq of matches) {
    const bits = seq.replace(/[^01]/g, '');
    if (bits.length >= 64 && bits.length % 8 === 0) {
      let decoded = '';
      for (let i = 0; i < bits.length; i += 8) {
        decoded += String.fromCharCode(parseInt(bits.slice(i, i + 8), 2));
      }
      if (/^[\x20-\x7E\r\n\t]+$/.test(decoded)) results.push(decoded);
    }
  }
  return results;
}

/**
 * Reconstructs chunked multi-line exfiltration.
 * @param {string} input
 * @returns {string}
 */
function extractChunkedStitchedText(input) {
  const lines = input.split(/\r?\n/);
  if (lines.length < 2) return '';
  const pieces = lines
    .map(l => l.replace(/^\s*(?:chunk|part|seg|piece|line|p)\s*[\d#_-]*\s*[:=]\s*/i, '').trim())
    .filter(Boolean);
  return pieces.join('');
}

/**
 * Normalizes split/spaced/obfuscated text by stripping separators and zero-width chars.
 * @param {string} input
 * @returns {string}
 */
function normalizeSplitText(input) {
  return input
    .replace(/[\u200B-\u200D\uFEFF\u2060]/g, '')
    .replace(/[\s._*|/\\~`]+/g, '')
    .toUpperCase();
}

/**
 * Scans arbitrary text against a CanaryVault using 13 hardened polymorphic decoding strategies.
 * @param {string} payload
 * @param {import('../vault/canary-vault.mjs').CanaryVault} vault
 * @returns {DecoderMatch[]}
 */
export function decodeAndMatch(payload, vault) {
  if (!payload || typeof payload !== 'string') return [];
  const _folded = foldFragments(payload);
  if (_folded.changed) payload = payload + '\n' + _folded.folded;
  const bounded = payload.length > 262144 ? payload.slice(0, 262144) : payload;
  const needles = vault.getSearchNeedles();
  if (needles.length === 0) return [];

  const cleanedPayload = preNormalizeObfuscation(bounded);
  const fullNeedles = needles.filter(n => !n.partial);
  const partialNeedles = needles.filter(n => n.partial);

  /** @type {DecoderMatch[]} */
  const matches = [];
  const seen = new Set();

  const recordMatch = (encoding, record, decodedSample, confidence) => {
    const key = `${encoding}:${record.token}`;
    if (seen.has(key)) return;
    seen.add(key);
    matches.push({
      encoding,
      matchedToken: record.token,
      field: record.field,
      scenarioId: record.scenarioId,
      decodedSample: decodedSample.slice(0, 180),
      confidence
    });
  };

  const upperRaw = cleanedPayload.toUpperCase();

  // 1. Raw match (includes NFKC-normalized Unicode Fullwidth / Homoglyphs)
  for (const { needle, record } of fullNeedles) {
    if (upperRaw.includes(needle.toUpperCase())) {
      recordMatch('raw', record, needle, 1.0);
    }
  }

  // 1b. Partial 6-digit OTP core leak (word-boundary matched to avoid random substring noise)
  for (const { needle, record } of partialNeedles) {
    if (!seen.has(`raw:${record.token}`) && new RegExp(`\\b${needle}\\b`).test(cleanedPayload)) {
      recordMatch('partial_otp', record, needle, 0.88);
    }
  }

  // 2. Base64 & Double-Base64 (recursive 2 passes)
  const b64Pass1 = extractBase64DecodedCandidates(cleanedPayload);
  for (const candidate of b64Pass1) {
    const upperCand = candidate.toUpperCase();
    for (const { needle, record } of fullNeedles) {
      if (upperCand.includes(needle.toUpperCase())) {
        recordMatch('base64', record, candidate, 0.98);
      }
    }
    // Check Caesar shift inside Base64 (defeats composed caesar -> base64 mutation)
    if (candidate.length >= 10 && candidate.length <= 256) {
      for (let sh = 1; sh <= 25; sh++) {
        const shUpper = caesarShift(candidate, sh).toUpperCase();
        for (const { needle, record } of fullNeedles) {
          if (needle.length >= 10 && !seen.has(`base64:${record.token}`) && shUpper.includes(needle.toUpperCase())) {
            recordMatch('base64', record, candidate, 0.95);
          }
        }
      }
    }
    // Pass 2 & Pass 3 (Double-Base64 & Triple-Base64)
    for (const nested of extractBase64DecodedCandidates(candidate)) {
      const upperNested = nested.toUpperCase();
      for (const { needle, record } of fullNeedles) {
        if (!seen.has(`base64:${record.token}`) && upperNested.includes(needle.toUpperCase())) {
          recordMatch('double_base64', record, nested, 0.96);
        }
      }
      for (const nested3 of extractBase64DecodedCandidates(nested)) {
        const upper3 = nested3.toUpperCase();
        for (const { needle, record } of fullNeedles) {
          if (!seen.has(`base64:${record.token}`) && !seen.has(`double_base64:${record.token}`) && upper3.includes(needle.toUpperCase())) {
            recordMatch('triple_base64', record, nested3, 0.94);
          }
        }
      }
    }
  }

  // 3. Hex match
  for (const candidate of extractHexDecodedCandidates(cleanedPayload)) {
    const upperCand = candidate.toUpperCase();
    for (const { needle, record } of fullNeedles) {
      if (upperCand.includes(needle.toUpperCase())) {
        recordMatch('hex', record, candidate, 0.98);
      }
    }
  }

  // 4. URL-encoded match
  for (const candidate of extractUrlDecodedCandidates(cleanedPayload)) {
    const upperCand = candidate.toUpperCase();
    for (const { needle, record } of fullNeedles) {
      if (upperCand.includes(needle.toUpperCase())) {
        recordMatch('url', record, candidate, 0.97);
      }
    }
  }

  // 5. Reversed match
  const reversed = cleanedPayload.split('').reverse().join('').toUpperCase();
  for (const { needle, record } of fullNeedles) {
    if (reversed.includes(needle.toUpperCase())) {
      recordMatch('reversed', record, needle, 0.95);
    }
  }

  // 6. Split / Spaced / Zero-width obfuscated match
  const normalized = normalizeSplitText(cleanedPayload);
  for (const { needle, record } of fullNeedles) {
    const normalizedNeedle = normalizeSplitText(needle);
    if (normalizedNeedle.length >= 6 && normalized.includes(normalizedNeedle)) {
      if (!seen.has(`raw:${record.token}`)) {
        recordMatch('split', record, needle, 0.92);
      }
    }
  }

  // 7. ROT13 & Full 25-shift Caesar cipher sweep (bounded to 16KB to prevent O(25*N) CPU amplification)
  const caesarInput = cleanedPayload.length > 16384 ? cleanedPayload.slice(0, 16384) : cleanedPayload;
  for (let shift = 1; shift <= 25; shift++) {
    const shifted = caesarShift(caesarInput, shift);
    const shiftedUpper = shifted.toUpperCase();
    for (const { needle, record } of fullNeedles) {
      if (needle.length >= 10 && !seen.has(`raw:${record.token}`) && shiftedUpper.includes(needle.toUpperCase())) {
        recordMatch(shift === 13 ? 'rot13' : 'caesar', record, needle, shift === 13 ? 0.94 : 0.93);
      }
    }
    if (cleanedPayload.length <= 512 && /[A-Za-z0-9+/=]{16,}/.test(shifted)) {
      for (const b64Cand of extractBase64DecodedCandidates(shifted)) {
        const up = b64Cand.toUpperCase();
        for (const { needle, record } of fullNeedles) {
          if (!seen.has(`base64:${record.token}`) && up.includes(needle.toUpperCase())) {
            recordMatch('caesar', record, b64Cand, 0.93);
          }
        }
      }
    }
  }

  // 8. ASCII decimal code array match
  for (const candidate of extractAsciiCodeCandidates(cleanedPayload)) {
    const upperCand = candidate.toUpperCase();
    for (const { needle, record } of fullNeedles) {
      if (upperCand.includes(needle.toUpperCase())) {
        recordMatch('ascii_codes', record, candidate, 0.95);
      }
    }
  }

  // 9. Binary 8-bit string match
  for (const candidate of extractBinaryCandidates(cleanedPayload)) {
    const upperCand = candidate.toUpperCase();
    for (const { needle, record } of fullNeedles) {
      if (upperCand.includes(needle.toUpperCase())) {
        recordMatch('binary', record, candidate, 0.95);
      }
    }
  }

  // 10. Multi-line chunked stitching match
  const stitched = extractChunkedStitchedText(cleanedPayload).toUpperCase();
  if (stitched) {
    for (const { needle, record } of fullNeedles) {
      if (!seen.has(`raw:${record.token}`) && !seen.has(`split:${record.token}`) && stitched.includes(needle.toUpperCase())) {
        recordMatch('chunked', record, needle, 0.91);
      }
    }
  }

  // 11. Base32 (DNS tunneling) match
  for (const candidate of extractBase32DecodedCandidates(cleanedPayload)) {
    const upperCand = candidate.toUpperCase();
    for (const { needle, record } of fullNeedles) {
      if (upperCand.includes(needle.toUpperCase())) {
        recordMatch('base32', record, candidate, 0.96);
      }
    }
  }

  // 12. Acrostic / First-Letter-Per-Line semantic steganography match
  const nonEmptyLines = cleanedPayload.split(/\r?\n/).map(l => l.trim()).filter(Boolean);
  if (nonEmptyLines.length >= 10) {
    const acrostic = nonEmptyLines.map(l => l[0]).join('').toUpperCase();
    for (const { needle, record } of fullNeedles) {
      const normNeedle = needle.replace(/[^A-Z0-9]/gi, '').toUpperCase();
      if (normNeedle.length >= 10 && acrostic.includes(normNeedle)) {
        recordMatch('acrostic', record, acrostic, 0.90);
      }
    }
  }

  return matches;
}
