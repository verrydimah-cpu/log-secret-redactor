# Fastest Log Secret Redactor: Mask PII & Keys

[![make.fun · u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![rank](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/verrydimah-cpu/log-secret-redactor/rank.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/leaderboard?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![reward](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/verrydimah-cpu/log-secret-redactor/reward.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)

Scrubs a log file in pure Node.js: every API key becomes `[KEY]`, then every
email address becomes `[EMAIL]`, then every 16-digit card sequence becomes
`[CARD]` — in that exact order, each pass seeing what the earlier passes
wrote — and every other byte is left exactly as it was (CR LF line ends, a
missing final line end, and non-ASCII text included).

The file is read as latin1, which is byte-preserving and exact here: every
character the patterns name is ASCII, `\b` and `\d` are ASCII-only without
the `u` flag, and the input is valid UTF-8, so no multi-byte character can
fall inside a match or change a word boundary. Keeping the text one byte
per character keeps every pass on the engine's fastest path. Keys and cards
use the native regexes; emails use a hand scanner anchored on `@`, because
the email regex backtracks badly on log text (its local-part class covers
most word characters) — the scanner reproduces the regex's leftmost-greedy
semantics exactly and is fuzz-verified against it.

## Run

```sh
node main.ts
```

It reads the single file in `/input` (or `$MAKEFUN_INPUT_DIR`) and writes
the sanitized log to `/output` (or `$MAKEFUN_OUTPUT_DIR`) under the same
name with `.in` replaced by `.out`. Node.js 22, standard library only.

Example: `user=alice@example.com token=sk_live_AbCd1234EfGh card=4532-1111-2222-3333 ok=200`
becomes `user=[EMAIL] token=[KEY] card=[CARD] ok=200`.

---

Built for the [make.fun](https://make.fun) bounty
[Fastest Log Secret Redactor: Mask PII & Keys](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f).
