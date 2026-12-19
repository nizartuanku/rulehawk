# Check Point

RuleHawk audits a Check Point **access policy layer** from the JSON the
Management API returns. It never logs in to the management server: you run the
export and paste or upload the JSON.

## 1. Use a read-only administrator

Create an administrator whose permission profile is **Read Only All**
(SmartConsole → Manage & Settings → Permissions & Administrators), or use one you
already have. The export below only reads.

## 2. Export each layer

On the management server (or any host with `mgmt_cli`):

```bash
mgmt_cli login user "<read-only-admin>" > sid.txt          # add the password as your security policy allows
mgmt_cli -s sid.txt show access-layers --format json        # lists the layer names
mgmt_cli -s sid.txt show access-rulebase name "Network" \
  details-level full use-object-dictionary true limit 500 --format json > network.json
mgmt_cli -s sid.txt logout
```

- **More than 500 rules:** repeat with `offset 500`, `offset 1000`, … RuleHawk
  joins pages that share a layer name, in order.
- **Several ordered layers** (for example *Network* then *Application*): export
  each, then put the documents in one JSON array — `jq -s . network.json app.json`.
  Each layer is audited on its own.
- **Inline layers:** the parent rule (*Apply Layer*) is kept but never treated
  as terminating. Export the inline layer by its name to audit its rules too.

Paste the JSON into RuleHawk with vendor **Check Point**. Gaia `clish` text is
not an access policy and is refused with this how-to.

## 3. What is audited, and what is not

| Item | How RuleHawk treats it |
|---|---|
| Hosts, networks, address ranges, groups (nested) | Resolved to CIDRs |
| TCP/UDP/ICMP services and service groups (`>1023`, `<1024` included) | Resolved to protocol and ports |
| Sections | Flattened in rule order |
| Accept, Drop, Reject | Allow or deny |
| Ask, Inform, User/Client/Session Auth | Allow, **conditional** |
| Apply Layer (inline layer) | Not terminating, conditional |
| Negated source, destination or service | Kept negated: only an earlier *any* can cover it |
| Time, VPN, Content, Install On other than the defaults | The rule is conditional |
| Access roles, application/site objects, dynamic and updatable objects | Not resolvable from the export; the rule is conditional and the objects are listed |
| Implied rules (Global Properties) | Not in the export: stated in an info finding, not audited |
| Several ordered layers | Audited separately; interaction between layers is not evaluated |
| NAT, threat prevention, HTTPS inspection, Multi-Domain | Not read in this release |

## Try it

[`docs/samples/checkpoint-network.json`](../samples/checkpoint-network.json) is
an anonymised *Network* layer. Its top finding is a drop rule that never
applies because the partner accept above it already matches.
