// Fastest Log Secret Redactor — masks API keys, emails and card numbers
// in a log, in that order, leaving every other byte untouched.
//
// The three passes are exactly the brief's, in the brief's order:
//   1. /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g            -> [KEY]
//   2. /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g -> [EMAIL]
//   3. /\b(?:\d{4}[- ]?){3}\d{4}\b/g                -> [CARD]
// Passes 1 and 3 are those regexes (pass 3 unrolled, same language).
// Pass 2 is a hand-written scanner with identical match semantics:
// the regex engine rescans every word-like run looking for an '@'
// that usually is not there, which costs far more than the rest of
// the program together. The scanner instead jumps from '@' to '@'
// with indexOf and, for each one, walks out the only candidate the
// regex could take there:
//   - the local part is the maximal [A-Za-z0-9._%+-] run ending at
//     the '@' (clipped at the end of the previous match, where the
//     regex search resumes; a shorter local part cannot rescue a
//     domain that fails, and the leftmost match uses the longest);
//   - the domain is the maximal [A-Za-z0-9.-] run after the '@',
//     split at its rightmost dot that still leaves a non-empty
//     head and at least two letters after it (the greedy domain
//     part backtracks to exactly that dot), and the match ends
//     after the full letter run following that dot.
// A failed '@' never moves the resume point, so a later '@' can
// still match with a local part reaching back across the failed
// candidate's domain (a@b@c.io -> a@[EMAIL]).
//
// The file is read and written as latin1, a byte-for-byte mapping:
// every character the patterns name is ASCII, and every byte >= 128
// is a non-word, non-class character under either reading, so the
// matches — and every untouched byte — are the same as decoding
// UTF-8, while the string stays one byte per character.

// CommonJS require, not import: with no package.json this file parses
// as CommonJS, so Node skips the ES-module syntax-detection reparse.
const { readdirSync, readFileSync, writeFileSync } = require('node:fs');

const inDir = process.env.MAKEFUN_INPUT_DIR || '/input';
const outDir = process.env.MAKEFUN_OUTPUT_DIR || '/output';
const name = readdirSync(inDir)[0];

// Character classes for the email scanner, by latin1 code.
const LOCAL = new Uint8Array(256); // [A-Za-z0-9._%+-]
const DOMAIN = new Uint8Array(256); // [A-Za-z0-9.-]
const LETTER = new Uint8Array(256); // [A-Za-z]
for (let c = 0; c < 256; c++) {
  const letter = (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
  const digit = c >= 48 && c <= 57;
  LETTER[c] = letter ? 1 : 0;
  LOCAL[c] = letter || digit || c === 46 || c === 95 || c === 37 || c === 43 || c === 45 ? 1 : 0;
  DOMAIN[c] = letter || digit || c === 46 || c === 45 ? 1 : 0;
}

function redactEmails(s) {
  const n = s.length;
  let at = s.indexOf('@');
  if (at === -1) return s;
  let parts = null;
  let last = 0; // start of the not-yet-copied span
  let resume = 0; // where the regex search would resume
  while (at !== -1) {
    let a = at;
    while (a > resume && LOCAL[s.charCodeAt(a - 1)]) a--;
    let end = -1;
    if (a < at) {
      let j = at + 1;
      while (j < n && DOMAIN[s.charCodeAt(j)]) j++;
      // Rightmost dot with a non-empty head and >= 2 letters after it.
      for (let p = j - 1; p >= at + 2; p--) {
        if (s.charCodeAt(p) === 46 && p + 2 < n && LETTER[s.charCodeAt(p + 1)] && LETTER[s.charCodeAt(p + 2)]) {
          end = p + 3;
          while (end < n && LETTER[s.charCodeAt(end)]) end++;
          break;
        }
      }
    }
    if (end !== -1) {
      if (parts === null) parts = [];
      parts.push(s.slice(last, a), '[EMAIL]');
      last = end;
      resume = end;
      at = s.indexOf('@', end);
    } else {
      at = s.indexOf('@', at + 1);
    }
  }
  if (parts === null) return s;
  parts.push(s.slice(last));
  return parts.join('');
}

const text = readFileSync(inDir + '/' + name, 'latin1');
const out = redactEmails(text.replace(/(?:sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g, '[KEY]'))
  .replace(/\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b/g, '[CARD]');
writeFileSync(outDir + '/' + name.replace(/\.in$/, '.out'), out, 'latin1');
