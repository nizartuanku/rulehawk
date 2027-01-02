# Changelog

## Unreleased

- Docs: the README says plainly that history is the same in every edition. No current build deletes old findings; the per-edition history limits in the edition table were never built.

## 0.2.1 — 2027-01-02

- **Fixed: rules in different Cisco ASA access lists, or different iptables chains, are no longer compared with each other.** Up to 0.2.0 a config with several lists was read as one long list. A deny that works could be reported as "never applies" because of a permit in another list, and a closing `deny ip any any` was reported as shadowing the rules of the next list. **If you audited such a config with 0.2.0 or earlier, audit it again, and do not remove a rule because of an old shadow finding.** Shadowing inside one list is reported as before.
- **Fixed: drift now sees a rule removed from one list while an identical rule stays in another.** Up to 0.2.0 that removal was not reported.
- **Upgrade note, Cisco ASA and iptables only.** Findings now belong to their access list or chain, so their identity changes once: after the upgrade the old findings resolve and the ones that still apply come back as new, which also sends alerts if you use them. Findings you suppressed or acknowledged on these configs need to be marked again. Baselines are kept. Counts on the shipped samples are unchanged.
- Docs: the README says plainly that the custom scan interval in the edition table is not in any current build.
- Docs: the README says plainly that multi-user, listed for Team in the edition table, is not in any current build.
- **Fixed: deleting a config now resolves its findings.** Up to 0.2.0 they stayed open, with no config behind them, and kept counting in the dashboard totals. Deleting a config now resolves them at once and sends the usual "resolved" events to your alert channels and SIEM export. A scan that is still running when the config is deleted cannot bring them back.
- On the first start after upgrading, open findings left behind by configs deleted earlier are resolved the same way. Suppressed findings and history are kept.
- PAN-OS and Check Point configs are read with the parsers of RuleForge 0.1.8 instead of a pre-release revision. Findings on the shipped samples are the same.
- Docs: the README says plainly that the email, Slack, Telegram, PagerDuty and MS Teams channels in the edition table are not in any current build. Webhook, syslog and the SIEM export are.
- Docs: Honest limits now says that a FortiGate config without any policy shows 0 findings.
- Repository hygiene: a stray local run log (`rh.log`) is no longer tracked, and `*.log` is ignored.

## 0.2.0 — 2026-12-19

- **Palo Alto PAN-OS and Check Point.** Two new vendors in the same audit: PAN-OS security rulebases from the configuration in set format (`paloalto`), and Check Point access layers from the Management API JSON (`checkpoint`, `show access-rulebase … --format json`). Both are read by RuleForge's parsers and flattened into RuleHawk's rule model, so shadowing, duplicates, permissive rules, hygiene and drift work for them unchanged.
  - Address and service objects and groups resolve to addresses and ports (nested groups, cycle-safe, depth-capped); IPv4 ranges become CIDRs; Check Point `>1023`/`<1024` port specs are understood.
  - Each PAN-OS zone pair is its own row, and a rule never covers another zone pair; several vsys and several Check Point ordered layers are audited separately; paged Check Point exports are joined by layer name.
  - Matches the rule model cannot represent make a rule *conditional* (never reported as covering another rule, never as a broad allow): App-ID, URL category, User-ID, schedule, HIP, `rule-type intrazone/interzone`, `service application-default`; Check Point time, VPN, content, install-on, access roles, application objects, Ask/Inform, Apply Layer. Negated cells stay negated, so only an earlier *any* can cover them. FQDN objects, dynamic groups and external lists are not resolved (no DNS, no network calls) and are listed.
- **Findings about the audit itself (`model.*`, info/low).** `model.conditional_share` says how many rules were audited as conditional and which; others report unresolved and FQDN objects, cyclic or too-deep groups, the expansion cap, separate rulebases or layers, Panorama ordering, and what the vendor does implicitly (PAN-OS default rules, Check Point implied rules). The conditional share is reported for every vendor, so the iptables sample now shows one info finding for its connection-state rules.
- Shadow and duplicate findings for PAN-OS and Check Point carry the vendor rule name in `evidence.rule_name`.
- **Upgrade note — finding identity for interface-scoped rules.** A rule's match key now includes its interface or zone pair when it has one, so the same addresses on two zone pairs are two rules and moving a rule to another zone is drift. For existing FortiGate and pfSense configs this changes the fingerprint of interface-scoped findings once: after upgrading, the old findings resolve and reappear under the new identity on the next audit. Counts on the shipped samples are unchanged.
- Dashboard: the config file picker accepts `.json` (Check Point exports); the vendor list and file picker have accessible names; text and button colours meet WCAG AA contrast in both themes (axe-core: 0 violations, light and dark).
- PAN-OS XML exports and Check Point Gaia text are refused with the export command to use instead.
- Docs: `docs/INSTALL.md`, `docs/USER-GUIDE.md`, `docs/vendors/paloalto.md` and `docs/vendors/checkpoint.md` (read-only export accounts and what is audited); two new samples; `docs/CONCEPTS.md` download commands point at the `v0.2.0` tag (they pointed at `v0.1.5` rather than `releases/latest`, so they keep working after each release).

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
