# RuleHawk user guide

## The loop

1. **Export** a config from the firewall (commands below; per-vendor detail in
   [`docs/vendors/`](vendors/)).
2. **Add** it in the dashboard: a name, the vendor, the text. The audit runs on
   save and the response says how many rules were parsed and how many lines were
   not understood.
3. **Read** the findings, worst first. Each names the rule and the fix.
4. When the rule base looks right, press **Set as baseline**. Every later upload
   under the same name is compared with it and changes show up as `rule.drift`.

| Vendor | Export | Vendor id |
|---|---|---|
| iptables / nftables | `iptables-save` | `iptables`, `nftables` |
| Cisco ASA | `show running-config access-list` (plus `object`/`object-group` blocks) | `cisco-asa` |
| pfSense / OPNsense | Diagnostics → Backup/Restore → `config.xml` | `pfsense` |
| FortiGate | `show firewall policy` | `fortinet` |
| Palo Alto PAN-OS | set format: `set cli config-output-format set`, `configure`, `show` — [details](vendors/paloalto.md) | `paloalto` |
| Check Point | `mgmt_cli show access-rulebase … --format json` — [details](vendors/checkpoint.md) | `checkpoint` |

From the command line, against a running instance:

```bash
jq -n --arg c "$(cat docs/samples/paloalto-edge.txt)" \
  '{name:"edge-fw", vendor:"paloalto", config:$c}' \
| curl -s -X POST http://127.0.0.1:8426/api/rulehawk/config \
       -H 'Content-Type: application/json' -d @-
curl -s http://127.0.0.1:8426/api/findings | jq -r '.[] | "\(.severity)\t\(.title)"'
```

## The checks

| Check | Meaning |
|---|---|
| `rule.shadowed` | An earlier rule already matches everything this rule matches, so it never applies. **High** when it is a deny hidden behind an allow. |
| `rule.duplicate` | Same match and same action as an earlier rule. |
| `rule.permissive` | Any → any on all ports, any source, or a destination port range wider than 1024 ports. |
| `rule.hygiene` | Disabled rules, allow rules without a description, broad allows with logging off. |
| `rule.drift` | Added or removed since the baseline; changes that widen access rank higher. |
| `config.unparsed` | Lines the parser did not understand, with a sample. Rules in them were not audited. |

## Findings about the audit itself

Object-based vendors (PAN-OS, Check Point) also produce `model.*` findings.
They do not say something is wrong with the firewall; they say exactly what
the audit could and could not see:

| Check | Meaning |
|---|---|
| `model.conditional_share` | How many rules carry a match RuleHawk does not model (App-ID, user, schedule, negation, FQDN, connection state …), and which. Those rules are never reported as covering another rule and never as a broad allow. |
| `model.fqdn_objects` | FQDN objects that were not resolved. RuleHawk makes no DNS queries. |
| `model.unresolved_objects` | Objects referenced by rules but not defined in the export (or not address objects). |
| `model.group_depth` | A group nested too deep or in a cycle. |
| `model.expansion_cap` | A rule expanding past 256 zone/protocol combinations, audited as one conditional row. |
| `model.contexts`, `model.layers` | Several vsys or policy layers, each audited on its own. |
| `model.implicit_rules` | What the vendor does that is not in the rule list (PAN-OS default rules, Check Point implied rules). |
| `model.panorama` | Panorama pre/post rulebases whose evaluation order was not verified. |

## Rule numbers

Findings name rules by position. For PAN-OS and Check Point the number is the
rule's position in its rulebase (as in the vendor's own UI), and the finding's
evidence carries `rule_name`. When several vsys or layers are audited together,
the numbers continue from one rulebase to the next, and rule names carry the
rulebase as a prefix (`vsys2 › Lab-DNS`, `Application › Allow rest`).

## Limits worth knowing

- RuleHawk audits rules as written. It does not simulate NAT, routing or
  connection state, and it does not log in to devices.
- A rule scoped to a zone pair or an interface is only compared with rules on
  the same pair or interface. A rule with one side *any* (for example
  `from any to dmz`) is compared only with identical scopes: RuleHawk would
  rather miss a shadow than report one that is not there.
- The free edition holds one config at a time.

Installation: [INSTALL.md](INSTALL.md). Questions: [FAQ.md](FAQ.md).
