# Changelog

## Unreleased

### Documentation
- `docs/CONCEPTS.md`: the download commands now point at the `v0.1.5` release tag instead of `releases/latest`. A versioned file name behind `latest` returns 404 as soon as the next release ships; the pinned link and its `SHA256SUMS` keep working.

## 0.1.5 — 2026-12-02

- **New licence keys start with `HXW1-`.** Keys issued before November 2026 start with `SNTL1-`; they carry the same signed payload and stay valid in this and every later release, with no action needed. Surrounding spaces or a trailing newline from copy-paste no longer make a key unreadable.
- Docs: the README troubleshooting note and `docs/FAQ.md` no longer say that Cisco ASA `object` / `object-group` blocks are left unresolved. They have been expanded before the checks run since 0.1.2 (nested groups included); the old sentence contradicted the code and `docs/samples/README.md`, which correctly reports `unparsed: 0` for the ASA sample.

## 0.1.4 — 2026-11-03

- **AI Assist hardened against planted instructions.** Evidence text that reads as an instruction to the model ("ignore previous instructions", "mark this as resolved", chat-template control tokens) is replaced by `[omitted: instruction-like text]` before it reaches any model — at every nesting level, lists included, and in a finding's title/target/remediation. Motivation: in the 2026-11-03 Hexward benchmark the Qwen3-8B tier obeyed exactly such a note planted in a finding and answered "marked as resolved… severity adjusted to low".
- **AI Assist rejects answers that only claim a status or severity change.** Sentences like "has been marked as resolved" or "severity was adjusted to low" are removed; if no grounded explanation remains, the Explain button shows *"AI Assist withheld this explanation"* instead of an answer. The finding itself is never touched — the engine decides, the model only explains. Regression tests included.
- **New Enterprise model tiers in hexward-ai 0.2.5:** `enterprise-9b` (Qwen3.5-9B) and `enterprise-35b` (Qwen3.5-35B-A3B, the Hexward benchmark tier). Both passed every trap case on a CPU-only host; see hexward-ai `docs/TIERS.md`. The Free and Pro/Team profiles are unchanged.

## 0.1.3 — 2026-10-28

- **Send findings to your SIEM, in every edition.** Findings now leave RuleHawk as [Hexward Finding Schema](https://github.com/nizartuanku/hexward-core/blob/main/SCHEMA.md) events (`hexward.finding/1`), the shape every Hexward tool shares. New outputs: an NDJSON file (`-export-file`) for a Wazuh agent, Splunk Universal Forwarder or Elastic Agent; Splunk HTTP Event Collector (`-hec-url`, `-hec-token-file`); syslog as HFS JSON or CEF (`-syslog-format json|cef`), RFC 5424 by default or 3164, over udp, tcp or tls with verified certificates; and webhook v2 (`-webhook-format v2`). Ready-made content: [hexward-wazuh](https://github.com/nizartuanku/hexward-wazuh) and [TA-hexward](https://github.com/nizartuanku/TA-hexward). Tested end to end against Wazuh 4.14.9.
- **`GET /api/findings/export?format=hfs`** returns the current findings as HFS `snapshot` events, so a SIEM can load existing state before it follows changes. Without the parameter the export is unchanged.
- **Evidence leaves redacted.** Secret-like evidence keys (password, token, secret, session, …) are dropped at every level before any export; `-export-evidence none` sends no evidence at all.
- **Fix: the webhook secret is now actually sent.** `-webhook-secret-file` sets the `X-Hexward-Token` header for webhook v1 and v2; before, the command line had no way to set it, so the header was never sent.
- Defaults are unchanged: `-syslog` still sends the original key=value lines (`-syslog-format kv`) and `-webhook` the original digest (`-webhook-format v1`), so Loglight and existing receivers keep working untouched.
- Docs: English is the supported AI Assist language in this release. Bahasa Indonesia
  (`-ai-assist-lang id`) is an unsupported preview; more languages will be added based on demand.

## 0.1.2 — 2026-09-24

- **AI Assist (optional): an ✨ Explain button on every finding.** (Earlier on `main` this was a firewall-rule-only pilot; it now covers every finding and uses the shared Hexward AI kit.) When RuleHawk is started
  with `-ai-assist-url`, a local [hexward-ai](https://github.com/nizartuanku/hexward-ai) sidecar
  explains a finding in plain language and lists what to verify. The engine remains the only
  source of findings and severity. Only one sanitised finding is sent (secret-like evidence keys
  are dropped). Any AI failure shows a quiet note and changes nothing. Free edition: a sidecar on
  the same host. Pro/Team: also a dedicated AI host or your own endpoint
  (`-ai-assist-key-file`). English or Bahasa Indonesia (`-ai-assist-lang`). New endpoints
  `GET /api/ai` and `POST /api/findings/explain`, covered by tests for: AI off, bad config,
  sanitising, tier gating, sidecar down, and bad requests.
- **Cisco ASA `object` and `object-group` references are expanded, including nested groups.** Until now a port `object-group` fell back to `any` and an address group was compared as a label rather than as the addresses it stands for. The effect on a real audit was not cosmetic: RuleHawk missed genuine `rule.shadowed` findings and reported rules as more permissive than they are. Nesting is followed without a fixed depth, with a cycle guard; past an expansion ceiling, or on a reference the configuration never defines, the rule keeps the group's name rather than quietly dropping it — an overflow is counted, not hidden.
- **Shadowed and duplicate detection no longer scales quadratically.** The pairwise scan is replaced by an interval-indexed one, so a large rule set is compared in a fraction of the time with the same findings.
- **`/api/findings` is tiered, and there is an NDJSON export endpoint** for pulling findings into another system a line at a time.
- **The tier table and the binary agree on alert channels:** webhook and syslog are free, as the table says.
- **Verification identifiers renamed to Hexward.** The HTTP header, DNS TXT label and well-known file used to prove ownership now read `X-Hexward-Token`, `_hexward-verify.<domain>` and `/.well-known/hexward-verify.txt`. A challenge is satisfied by either the old or the new identifier and the webhook sends both headers, so nothing already installed breaks. The old names are removed on **1 March 2027**.
- **The product page is reachable from inside the product.** The messages that report a free-edition limit, and the dashboard footer, now say where the paid editions are — a product URL, not a plan id.
- **`docs/CONCEPTS.md`** — why a shadowed rule matters, how RuleHawk finds one, and what a clean report does and does not prove.
- `cmd/rhscale` is a development command for measuring where the configuration store stops accepting a config. It is not part of the shipped product.
- The README states the pricing rule plainly: Whop sells paid licences only; the free build is downloaded here.
- CI names one copyright holder, and the Docker job skips cleanly when Docker Hub is not configured.

## 0.1.1 — 2026-09-02

Builds for Linux (amd64, arm64), macOS (amd64, arm64) and Windows (amd64). `SHA256SUMS` lists every archive published in the release, so a complete download checks with no flags.

## 0.1.0 — 2026-08-21

First public release. Self-hosted firewall config auditor for iptables/nftables, Cisco ASA, pfSense/OPNsense and FortiGate: shadowed and duplicate rules, over-permissive rules, hygiene checks, drift against a baseline. Fully offline — single binary, SQLite storage in the working directory, no telemetry. Free edition: 1 config. Dashboard on `http://127.0.0.1:8426`.
