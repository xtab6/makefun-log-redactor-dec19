// Fastest Log Secret Redactor: mask API keys, emails and card numbers.
// Three passes in the brief's exact order, each pass seeing the previous
// pass's output, matching JavaScript regex semantics byte for byte:
//   1. /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g        -> [KEY]
//   2. /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g -> [EMAIL]
//   3. /\b(?:\d{4}[- ]?){3}\d{4}\b/g            -> [CARD]
// Every pattern names only ASCII characters and a match never contains a
// non-ASCII character, so the input is handled as latin1: one char per
// byte, UTF-8 bytes pass through untouched, no decode/encode cost.
import { readdirSync, readFileSync, writeFileSync, unlinkSync } from 'node:fs';

const KEY_RE = /(?:sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g;
const CARD_RE = /\b(?:\d{4}[- ]?){3}\d{4}\b/g;

// Character classes as lookup tables indexed by char code (< 128; codes
// >= 128 are in no class, exactly as the ASCII-only patterns read them).
const LOCAL = new Uint8Array(128); // email local part: A-Za-z0-9._%+-
const DOMAIN = new Uint8Array(128); // email domain run: A-Za-z0-9.-
const LETTER = new Uint8Array(128); // A-Za-z
for (let c = 48; c <= 57; c++) { LOCAL[c] = 1; DOMAIN[c] = 1; }
for (let c = 65; c <= 90; c++) { LOCAL[c] = 1; DOMAIN[c] = 1; LETTER[c] = 1; }
for (let c = 97; c <= 122; c++) { LOCAL[c] = 1; DOMAIN[c] = 1; LETTER[c] = 1; }
LOCAL[46] = 1; LOCAL[95] = 1; LOCAL[37] = 1; LOCAL[43] = 1; LOCAL[45] = 1; // . _ % + -
DOMAIN[46] = 1; DOMAIN[45] = 1; // . -

function isIn(table, code) {
  return code < 128 && table[code] === 1;
}

// Pass 2, anchored at '@'. The regex takes the leftmost match: for the
// first '@' (in order) whose local run is non-empty and whose domain run
// can end in a dot plus at least two letters, the match starts at the
// beginning of that local run (never before the previous match's end)
// and ends after the greedy letter run following the rightmost usable
// dot in the domain run. Scanning '@' positions left to right and
// resuming after each match reproduces that exactly, without the
// backtracking a regex pays on long word runs with no '@' in them.
function redactEmails(text) {
  let at = text.indexOf('@');
  if (at === -1) return text;
  const n = text.length;
  let parts = null;
  let copied = 0; // text[0..copied) is already in parts
  let resume = 0; // a match may not start before here
  while (at !== -1) {
    // Local run: maximal LOCAL chars ending just before '@'.
    let start = at;
    while (start > resume && isIn(LOCAL, text.charCodeAt(start - 1))) start--;
    if (start < at) {
      // Domain run: maximal DOMAIN chars starting just after '@'.
      let runEnd = at + 1;
      while (runEnd < n && isIn(DOMAIN, text.charCodeAt(runEnd))) runEnd++;
      // Rightmost dot in the run with a non-empty part before it and at
      // least two letters right after it; the match then takes every
      // consecutive letter after that dot.
      let end = -1;
      for (let dot = runEnd - 1; dot > at + 1; dot--) {
        if (text.charCodeAt(dot) !== 46) continue; // '.'
        let e = dot + 1;
        while (e < n && isIn(LETTER, text.charCodeAt(e))) e++;
        if (e - dot >= 3) { end = e; break; }
      }
      if (end !== -1) {
        if (parts === null) parts = [];
        parts.push(text.slice(copied, start), '[EMAIL]');
        copied = end;
        resume = end;
        at = text.indexOf('@', end);
        continue;
      }
    }
    at = text.indexOf('@', at + 1);
  }
  if (parts === null) return text;
  parts.push(text.slice(copied));
  return parts.join('');
}

function redact(text) {
  let out = text;
  // Passes 1 and 3 are plain regex replaces: measured on the 1.8 MB
  // practice log they beat hand scans (the engine skips non-matching
  // text faster than a per-character loop), while the email pattern's
  // backtracking makes pass 2 the one worth hand-writing above.
  if (out.includes('k_')) out = out.replace(KEY_RE, '[KEY]');
  out = redactEmails(out);
  out = out.replace(CARD_RE, '[CARD]');
  return out;
}

// The grader mounts /input and /output; grade-local's process driver
// hands the same directories over as environment variables instead.
const inputDir = process.env.MAKEFUN_INPUT_DIR || '/input';
const outputDir = process.env.MAKEFUN_OUTPUT_DIR || '/output';

let inputName = null;
try {
  for (const name of readdirSync(inputDir)) {
    if (name.endsWith('.in')) { inputName = name; break; }
  }
} catch {
  inputName = null;
}

if (inputName !== null) {
  const text = readFileSync(inputDir + '/' + inputName, 'latin1');
  const out = redact(text);
  // Clean only the contents of the output folder, never the folder
  // itself: the grader mounts it and removing it would fail.
  try {
    for (const name of readdirSync(outputDir)) {
      try { unlinkSync(outputDir + '/' + name); } catch { /* keep going */ }
    }
  } catch { /* no output folder to clean */ }
  writeFileSync(outputDir + '/' + inputName.slice(0, -3) + '.out', out, 'latin1');
} else {
  // No /input (the brief's sample check pipes stdin instead).
  const text = readFileSync(0, 'latin1');
  process.stdout.write(redact(text), 'latin1');
}
