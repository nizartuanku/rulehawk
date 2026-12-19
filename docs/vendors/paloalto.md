# Palo Alto PAN-OS

RuleHawk audits a PAN-OS **security rulebase** from the configuration in
**set format**. It never logs in to the firewall: you export the text and paste
or upload it.

## 1. Use a read-only administrator

Exporting the configuration needs no write access. Create (or reuse) an
administrator with a read-only role:

- **Device → Administrators → Add**, role *Dynamic* → **Superuser (read-only)**
  or **Device administrator (read-only)**.
- On a multi-vsys firewall, a vsys administrator (read-only) sees only its
  vsys; export from an account that can see every vsys you want audited.

## 2. Export in set format

```text
admin@fw> set cli config-output-format set
admin@fw> configure
admin@fw# show
```

Save the session output to a file (for example with your SSH client's logging),
then paste it into RuleHawk with vendor **Palo Alto PAN-OS**. Lines that are not
`set …` commands are reported as unparsed, never silently dropped.

`show` in configuration mode prints the candidate configuration. If you have
uncommitted changes and want the running policy, commit or revert first.

## 3. What is audited, and what is not

| Item | How RuleHawk treats it |
|---|---|
| Address objects, ranges, groups (nested) | Resolved to CIDRs; cycles and depth are capped and reported |
| Service objects and groups, `service-http`, `service-https` | Resolved to protocol and ports |
| Zones | Each `from`/`to` zone pair is its own row; a rule never covers a different zone pair |
| `application`, `category`, `source-user`, `schedule`, HIP profiles, `rule-type intrazone/interzone`, `service application-default` | The rule is **conditional**: never reported as covering another rule, never as a broad allow |
| `negate-source` / `negate-destination` | Kept as a negated cell: only an earlier *any* can cover it |
| FQDN objects, dynamic address groups, external dynamic lists | Not resolved (RuleHawk makes no DNS or network calls); the rule is conditional and the objects are listed |
| `intrazone-default` / `interzone-default` | Stated in an info finding; not numbered rules |
| Several vsys | Audited as separate rulebases |
| Panorama pre/post rulebases | Audited in export order, with a finding saying the order was not verified |
| XML export, NAT, decryption, PBF, routing | Not read in this release |

## Try it

[`docs/samples/paloalto-edge.txt`](../samples/paloalto-edge.txt) is an
anonymised edge firewall. Its top finding is a deny that never applies because
an earlier partner allow covers it.
