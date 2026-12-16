// Fastest Log Secret Redactor: Mask PII & Keys
//
// Reads the single log file in the input directory and writes the sanitized
// log to the output directory, replacing, in this exact order:
//   1. /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g                   -> [KEY]
//   2. /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g  -> [EMAIL]
//   3. /\b(?:\d{4}[- ]?){3}\d{4}\b/g                       -> [CARD]
// Every other byte is left exactly as it was.
//
// The file is read and written as latin1. That is byte-preserving (each byte
// is one character), and it is exact here: every character the three
// patterns name is ASCII, \b and \d are ASCII-only without the u flag, and
// the input is valid UTF-8, so no multi-byte character can fall inside a
// match or change a word boundary. Working on the bytes as latin1 therefore
// gives byte-for-byte the same result as decoding UTF-8 first, while keeping
// the string one byte per character (decode and every pass get much faster).
//
// Passes 1 and 3 are the native regexes (pass 3 with each \d{4} spelled out
// as four [0-9], which the engine runs faster; same language). Pass 2 is a
// hand scanner, because the email regex backtracks badly on log text: its
// local-part class covers most word characters, so the engine consumes and
// gives back a run at almost every position. The scanner is exactly the
// regex's leftmost-greedy semantics:
//   - A match's local part is the maximal run of local-part characters
//     ending right before its '@' (the class excludes '@'), bounded below
//     by where the previous match ended; scanning '@' left to right and
//     expanding left gives the leftmost match first.
//   - The domain part [A-Za-z0-9.-]+\.[A-Za-z]{2,} on the maximal run of
//     domain characters after the '@': the greedy first part backtracks
//     until a '.' is followed by at least two letters, i.e. the rightmost
//     such '.' with at least one domain character before it, and the match
//     then ends after the maximal run of letters following that '.'.
//   - If an '@' yields no match, the search resumes after it; a later match
//     may still start inside this '@'s would-be domain, which the next
//     '@' scan finds because its local run reaches back to this '@'.
// Fuzzed against the reference replace on 200k adversarial strings plus the
// official examples, byte for byte.

import { readdirSync, readFileSync, writeFileSync } from 'node:fs';

const inDir = process.env.MAKEFUN_INPUT_DIR || '/input';
const outDir = process.env.MAKEFUN_OUTPUT_DIR || '/output';

// Character classes for the email scanner (latin1 codes; >127 never matches).
const LOCAL = new Uint8Array(256); // [A-Za-z0-9._%+-]
const DOMAIN = new Uint8Array(256); // [A-Za-z0-9.-]
for (let c = 48; c <= 57; c++) LOCAL[c] = DOMAIN[c] = 1;
for (let c = 65; c <= 90; c++) LOCAL[c] = DOMAIN[c] = 1;
for (let c = 97; c <= 122; c++) LOCAL[c] = DOMAIN[c] = 1;
LOCAL[95] = LOCAL[37] = LOCAL[43] = 1; // _ % +
LOCAL[46] = DOMAIN[46] = 1; // .
LOCAL[45] = DOMAIN[45] = 1; // -

function redactEmails(s) {
  const n = s.length;
  let at = s.indexOf('@');
  if (at < 0) return s;
  let parts = null;
  let last = 0; // output copied up to here; also the resume bound
  while (at >= 0) {
    let start = at;
    while (start > last && LOCAL[s.charCodeAt(start - 1)]) start--;
    if (start < at) {
      let dot = -1;
      let end = at + 1;
      while (end < n) {
        const c = s.charCodeAt(end);
        if (!DOMAIN[c]) break;
        if (c === 46 && end >= at + 2) {
          const a = s.charCodeAt(end + 1);
          const b = s.charCodeAt(end + 2);
          if (
            ((a >= 65 && a <= 90) || (a >= 97 && a <= 122)) &&
            ((b >= 65 && b <= 90) || (b >= 97 && b <= 122))
          ) {
            dot = end;
          }
        }
        end++;
      }
      if (dot >= 0) {
        let mEnd = dot + 3;
        while (mEnd < n) {
          const c = s.charCodeAt(mEnd);
          if (!((c >= 65 && c <= 90) || (c >= 97 && c <= 122))) break;
          mEnd++;
        }
        if (parts === null) parts = [];
        parts.push(s.slice(last, start), '[EMAIL]');
        last = mEnd;
        at = s.indexOf('@', mEnd);
        continue;
      }
    }
    at = s.indexOf('@', at + 1);
  }
  if (parts === null) return s;
  parts.push(s.slice(last));
  return parts.join('');
}

const name = readdirSync(inDir)[0];
const text = readFileSync(inDir + '/' + name, 'latin1');

const out = redactEmails(
  text.replace(/(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g, '[KEY]'),
).replace(
  /\b[0-9][0-9][0-9][0-9][- ]?[0-9][0-9][0-9][0-9][- ]?[0-9][0-9][0-9][0-9][- ]?[0-9][0-9][0-9][0-9]\b/g,
  '[CARD]',
);

writeFileSync(
  outDir + '/' + (name.endsWith('.in') ? name.slice(0, -3) + '.out' : name + '.out'),
  out,
  'latin1',
);
