# `journalctl -o json` — real row shapes from a production journal

The fixture `doctor journal`'s memory tests fold: rows as `journalctl -o json`
actually emits them on a production host, captured 2026-12-01 from the
five-month journal of the ECS hub/edge deployment and sanitized. Until this
sample existed the tests folded hand-written rows of 4 fields and ~190 bytes;
production rows carry 23–36 fields and 1–2.5 KB, and the gap let the same
data-scale blind spot through three times (two RSS rounds and one
correctness regression — see the implementation record
`(internal design notes)`).

| file | what it is | rows | bytes / row (min / median / mean / max) |
|---|---|---|---|
| `sample.jsonl` | the three MESSAGE forms `journalctl` emits, exactly as emitted | 155 | 1,046 / 1,764 / 1,621 / 2,440 |
| `sample-plain.jsonl` | the same rows with every byte-array MESSAGE decoded and ANSI-stripped — the form the engine emits since the 2026-11-30 ANSI policy fix, and the all-plain input the zero-churn allocation bound is measured on | 155 | 1,037 / 1,319 / 1,240 / 1,452 |

The production reference for the per-row size is the full scan the sample
was taken beside: 693,957 rows / 1,084.5 MB ≈ 1,639 B per row (the sample's
mean is within 1% of it).

## The three MESSAGE forms (`sample.jsonl`)

| form | rows | why `journalctl` emits it |
|---|---|---|
| plain string | 45 | printable text, no escapes |
| byte array (`"MESSAGE" : [ 27, 91, … ]`) | 109 | the text carries a control character other than tab/newline — here the ANSI SGR sequences (`ESC[2m`, `ESC[33m …`) every engine line carried before the 2026-11-30 subscriber-assembly fix; `journalctl` deems such a field non-printable and emits its bytes |
| JSON-escaped string | 1 | quotes / backslashes inside the text (`\"`, `\\`); the production journal holds 1,059 such rows in 693,957 (0.15%) |

Both non-plain forms used to be skipped by the fold (a `&str` field
deserializes from neither an escaped string nor an array), which made the
face blind to roughly a third of the historical journal — the ANSI-era
rows. Those rows also carry `PRIORITY=6` throughout (the engines of that
era wrote no syslog level prefix), so under the default warning-and-worse
gate they stay invisible by design; what the fix changes is `--all-levels`
readings and the first-seen of every template that spans the ANSI era and
the plain era.

## Field set

36 distinct fields; 23–30 per row. The `stdout`-transport engine rows
(`_STREAM_ID`, `_SYSTEMD_INVOCATION_ID`, `_CMDLINE`, `_CAP_EFFECTIVE`,
`_SYSTEMD_CGROUP`, `PRIORITY`, `SYSLOG_FACILITY`, …), the `journal`-transport
systemd rows (`CODE_FILE` / `CODE_LINE` / `CODE_FUNC` / `JOB_TYPE` /
`JOB_RESULT` / `MESSAGE_ID` / `INVOCATION_ID` / `UNIT` /
`_SOURCE_REALTIME_TIMESTAMP`, `EXIT_CODE` / `EXIT_STATUS` / `N_RESTARTS` /
`UNIT_RESULT`), and the cursor / boot / machine ids on every row.

## Sanitization

Every identifier that could tie a row to its host was rewritten
deterministically; the shape of every row — field set, key order, value
types, `journalctl`'s exact JSON spelling (`" : "` separators, `[ a, b ]`
arrays) — is untouched.

- `__CURSOR`, `_BOOT_ID`, `_MACHINE_ID`, `INVOCATION_ID`,
  `_SYSTEMD_INVOCATION_ID`, `_STREAM_ID`: regenerated (fixed-value digests).
- `_HOSTNAME`: `host-a`. `_PID`: deterministic synthetic values.
- `__REALTIME_TIMESTAMP` / `_SOURCE_REALTIME_TIMESTAMP` /
  `__MONOTONIC_TIMESTAMP`: shifted to a synthetic timeline that starts at
  unix µs 1,700,000,000,000_000 (2023-11-14), preserving the real spacing
  and order — the sample spans about five months.
- Unit, slice and pack names that carried site identifiers → neutral
  names (`interflow-hub-a`, `interflow-hub-b`,
  `interflow-ingress-edge-b`); the generic ones are unchanged.
- Company service domains → `*.example.com`; developer hostnames →
  `agent-a` / `agent-b`; scanner SNI names → `scanner-N.example`.
- Public addresses → the RFC 5737 documentation ranges (loopback kept);
  circuits / stream ids → fixed-value digests of the same length; the agent
  token on a command line → `expose-000000000`.

## Use

The tests loop the sample to 1k and 100k rows (a fixture never sits in
memory either — any RSS growth belongs to the fold alone). When the engine's
log vocabulary or `journalctl`'s output changes, re-capture: take ~300 rows
from each of a few time windows (give `--since` and `--until` together — on
the host this sample came from, a bare `--until` matched no unit rows) plus
the rows with escapes, sanitize, and re-check the per-row mean against a full
scan's `scanned … (… MB)` footer.
