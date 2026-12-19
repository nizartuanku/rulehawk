package fwparse

// Palo Alto PAN-OS and Check Point support. These two vendors are object-based
// (zones, address and service objects, groups, layers), so they are parsed by
// RuleForge's shared parsers into its object model (fwir) and then flattened
// here into RuleHawk's rule model. One parser per vendor across the Hexward
// line; this file is only the adapter.
//
// The flattener under-claims on purpose. Anything that narrows a rule's match
// in a way fwrule cannot represent — an App-ID, a URL category, a User-ID
// condition, a schedule, a negated cell, an FQDN or dynamic group, a Check
// Point time/VPN/content column — marks the row Conditional, so it is never
// reported as covering another rule and never as an unconditional broad
// allow. A cell whose true match is unknown (negated, unresolved object) is
// kept as an opaque name, so only an earlier "any" can be said to cover it.

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/nizartuanku/ruleforge/fwir"
	rfparse "github.com/nizartuanku/ruleforge/parse"
	"github.com/nizartuanku/rulehawk/fwrule"
)

const (
	// maxGroupDepth caps nested group resolution; deeper nesting is reported.
	maxGroupDepth = 32
	// maxRowsPerRule caps how many fwrule rows one vendor rule may expand to
	// (zone pairs × protocol groups). Past it the rule is kept as one
	// conditional row and the cap is reported.
	maxRowsPerRule = 256
)

// Note is an observation about the parse itself rather than about one rule:
// what was not modelled, what the vendor does implicitly, where a cap was hit.
// The collector turns each note into a finding so the audit says exactly what
// it did and did not cover.
type Note struct {
	Check    string // e.g. "model.fqdn_objects"
	Severity string // "info" | "low"
	Key      string // stable discriminator for the fingerprint
	Title    string
	Detail   string
	Fix      string
}

// ---------------------------------------------------------------- PAN-OS --

func parsePANOS(config string) (Result, error) {
	body := strings.TrimSpace(config)
	if strings.HasPrefix(body, "<") {
		return Result{}, fmt.Errorf("PAN-OS XML export is not supported yet — export the configuration in set format: " +
			"`set cli config-output-format set`, then `configure` and `show`")
	}
	cfg, err := rfparse.Parse(fwir.VendorPANOS, []rfparse.Input{{Name: "config", Content: config, Size: int64(len(config))}})
	if err != nil {
		return Result{}, err
	}
	res := Result{Vendor: "paloalto"}
	var ctxs []*fwir.Context
	for i := range cfg.Contexts {
		x := &cfg.Contexts[i]
		res.Unparsed = append(res.Unparsed, x.Unparsed...)
		if len(x.Rules) > 0 {
			ctxs = append(ctxs, x)
		}
	}
	panorama := false
	for _, x := range ctxs {
		f := newFlattener(x, "paloalto")
		if len(ctxs) > 1 {
			f.ifacePrefix = x.Name + "|"
			f.namePrefix = x.Name + " › "
		}
		for _, r := range x.Rules {
			if strings.Contains(r.Raw, " pre-rulebase ") || strings.Contains(r.Raw, " post-rulebase ") {
				panorama = true
			}
			f.rule(r, panRuleFlags(x, r))
		}
		res.Rules = appendOffset(res.Rules, f.rows)
		res.Notes = append(res.Notes, f.notes()...)
	}
	res.Unparsed = dedupeStrings(res.Unparsed)

	if len(ctxs) > 1 {
		names := make([]string, 0, len(ctxs))
		for _, x := range ctxs {
			names = append(names, x.Name)
		}
		res.Notes = append(res.Notes, Note{
			Check: "model.contexts", Severity: "info", Key: "contexts",
			Title:  fmt.Sprintf("%d rulebases audited separately (%s)", len(ctxs), strings.Join(names, ", ")),
			Detail: "Each vsys/device-group is its own rulebase. Rules are compared only with rules of the same rulebase; an any-zone rule in one rulebase is not compared with zone-scoped rules (under-claim, never a false shadow).",
		})
	}
	if panorama {
		res.Notes = append(res.Notes, Note{
			Check: "model.panorama", Severity: "low", Key: "panorama",
			Title:  "Panorama pre/post rulebases found — evaluation order across them was not verified",
			Detail: "This release audits firewall (vsys) rulebases. Panorama pre-rulebase, local and post-rulebase rules were audited in the order they appear in the export, which may not be the order the firewall evaluates them.",
			Fix:    "Audit the firewall's own running config (set format) for an exact result.",
		})
	}
	if len(ctxs) > 0 {
		res.Notes = append(res.Notes, Note{
			Check: "model.implicit_rules", Severity: "info", Key: "panos-defaults",
			Title:  "PAN-OS default rules are not numbered rules here",
			Detail: "After the last rule PAN-OS applies intrazone-default (allow traffic within the same zone) and interzone-default (deny between zones). They are not in the rule list RuleHawk audits, so they are not reported as shadowed or permissive. Remember that same-zone traffic is allowed unless a rule denies it.",
			Fix:    "If same-zone traffic should be denied or logged, override intrazone-default or add an explicit rule.",
		})
	}
	return res, nil
}

// panRuleFlags reads what the IR does not model from the rule's own raw lines
// and from the parser's captured notes for it.
func panRuleFlags(x *fwir.Context, r fwir.Rule) ruleFlags {
	var fl ruleFlags
	desc := r.Desc
	if strings.Contains(desc, "[service application-default]") {
		fl.conditional = append(fl.conditional, "service application-default (ports follow the App-ID)")
		desc = strings.TrimSpace(strings.ReplaceAll(desc, "[service application-default]", ""))
	}
	fl.desc = desc
	if len(r.Apps) > 0 {
		fl.conditional = append(fl.conditional, "App-ID "+strings.Join(r.Apps, ","))
	}
	if len(r.URLCats) > 0 {
		fl.conditional = append(fl.conditional, "URL category "+strings.Join(r.URLCats, ","))
	}
	for _, line := range strings.Split(r.Raw, "\n") {
		t := strings.Fields(line)
		for i, tok := range t {
			if tok == "description" {
				break // free text from here on
			}
			v := ""
			if i+1 < len(t) {
				v = strings.Trim(t[i+1], "[]")
			}
			switch tok {
			case "negate-source":
				fl.negSrc = fl.negSrc || v == "yes"
			case "negate-destination":
				fl.negDst = fl.negDst || v == "yes"
			case "rule-type":
				if v == "intrazone" || v == "interzone" {
					fl.conditional = append(fl.conditional, "rule-type "+v)
				}
			case "schedule":
				if v != "" && v != "none" {
					fl.conditional = append(fl.conditional, "schedule "+v)
				}
			case "source-hip", "destination-hip":
				if v != "" && v != "any" {
					fl.conditional = append(fl.conditional, tok+" "+v)
				}
			}
		}
	}
	for _, c := range x.Captured {
		if c.Name == r.Name && c.Category == fwir.CapUserID {
			fl.conditional = append(fl.conditional, "User-ID source-user")
		}
	}
	fl.conditional = dedupeKeepOrder(fl.conditional)
	return fl
}

// ----------------------------------------------------------- Check Point --

func parseCheckPoint(config string) (Result, error) {
	body := strings.TrimSpace(config)
	if !strings.HasPrefix(body, "{") && !strings.HasPrefix(body, "[") {
		return Result{}, fmt.Errorf("Check Point input must be the JSON from the Management API: " +
			"mgmt_cli show access-rulebase name \"<layer>\" details-level full use-object-dictionary true limit 500 --format json")
	}
	var docs []json.RawMessage
	if strings.HasPrefix(body, "[") {
		if err := json.Unmarshal([]byte(body), &docs); err != nil {
			return Result{}, fmt.Errorf("invalid Check Point JSON: %v", err)
		}
	} else {
		docs = []json.RawMessage{json.RawMessage(body)}
	}

	// Group the export into layers. Pages of one layer (offset/limit) share a
	// name and are concatenated in order; documents without a rulebase are
	// object listings that apply to every layer.
	var layerOrder []string
	layerDocs := map[string][]json.RawMessage{}
	var objectDocs []json.RawMessage
	uid := map[string]cpRef{}
	var inline []map[string]any
	for _, d := range docs {
		var head map[string]json.RawMessage
		if err := json.Unmarshal(d, &head); err != nil {
			return Result{}, fmt.Errorf("invalid Check Point JSON document: %v", err)
		}
		collectCPObjects(head, uid, &inline)
		if _, ok := head["rulebase"]; !ok {
			objectDocs = append(objectDocs, d)
			continue
		}
		var name string
		_ = json.Unmarshal(head["name"], &name)
		if _, seen := layerDocs[name]; !seen {
			layerOrder = append(layerOrder, name)
		}
		layerDocs[name] = append(layerDocs[name], d)
	}
	if len(layerOrder) == 0 {
		return Result{}, fmt.Errorf("no access rulebase found in the Check Point JSON — export it with mgmt_cli show access-rulebase … --format json")
	}
	// Objects shown inline in rule cells (details-level full without an object
	// dictionary) are fed back to the parser as a listing so they resolve.
	if len(inline) > 0 {
		if b, err := json.Marshal(map[string]any{"objects": inline}); err == nil {
			objectDocs = append(objectDocs, b)
		}
	}

	res := Result{Vendor: "checkpoint"}
	for _, layer := range layerOrder {
		var inputs []rfparse.Input
		for i, d := range append(append([]json.RawMessage(nil), objectDocs...), layerDocs[layer]...) {
			inputs = append(inputs, rfparse.Input{Name: fmt.Sprintf("doc%d.json", i+1), Content: string(d), Size: int64(len(d))})
		}
		cfg, err := rfparse.Parse(fwir.VendorCheckPoint, inputs)
		if err != nil {
			return Result{}, err
		}
		for i := range cfg.Contexts {
			x := &cfg.Contexts[i]
			res.Unparsed = append(res.Unparsed, x.Unparsed...)
			f := newFlattener(x, "checkpoint")
			if len(layerOrder) > 1 {
				f.ifacePrefix = "layer:" + layer
				f.namePrefix = layer + " › "
			}
			for _, r := range x.Rules {
				f.rule(r, cpRuleFlags(x, r, uid))
			}
			res.Rules = appendOffset(res.Rules, f.rows)
			res.Notes = append(res.Notes, f.notes()...)
		}
	}
	res.Unparsed = dedupeStrings(res.Unparsed)

	if len(layerOrder) > 1 {
		res.Notes = append(res.Notes, Note{
			Check: "model.layers", Severity: "info", Key: "layers",
			Title:  fmt.Sprintf("%d policy layers audited separately (%s)", len(layerOrder), strings.Join(layerOrder, ", ")),
			Detail: "Check Point evaluates ordered layers one after another and a connection must be accepted by each. Rules are compared only within their own layer; interaction between layers is not evaluated, so a broad allow in a later layer is only as broad as the layers before it let through.",
		})
	}
	res.Notes = append(res.Notes, Note{
		Check: "model.implicit_rules", Severity: "info", Key: "cp-implied",
		Title:  "Check Point implied rules are not in the export and were not audited",
		Detail: "Implied rules (Global Properties → Firewall: control connections, ICMP, management access and similar) are enforced before, after or between your rules but are not part of show access-rulebase. RuleHawk audited the explicit rules only.",
		Fix:    "Review Global Properties → Firewall → Implied Rules in SmartConsole.",
	})
	return res, nil
}

type cpRef struct{ name, typ string }

// collectCPObjects records uid → name for every object the export carries, so
// action, time, VPN and install-on cells can be read by name, and collects
// objects shown inline in rule cells.
func collectCPObjects(head map[string]json.RawMessage, uid map[string]cpRef, inline *[]map[string]any) {
	for _, key := range []string{"objects-dictionary", "objects"} {
		var objs []map[string]any
		if err := json.Unmarshal(head[key], &objs); err != nil {
			continue
		}
		for _, o := range objs {
			if u, _ := o["uid"].(string); u != "" {
				n, _ := o["name"].(string)
				t, _ := o["type"].(string)
				uid[u] = cpRef{n, t}
			}
		}
	}
	var items []any
	if err := json.Unmarshal(head["rulebase"], &items); err != nil {
		return
	}
	var walk func(items []any)
	walk = func(items []any) {
		for _, it := range items {
			o, ok := it.(map[string]any)
			if !ok {
				continue
			}
			if sub, ok := o["rulebase"].([]any); ok {
				walk(sub)
			}
			for _, col := range []string{"source", "destination", "service", "time", "vpn", "install-on", "content"} {
				cells, _ := o[col].([]any)
				for _, c := range cells {
					m, ok := c.(map[string]any)
					if !ok {
						continue
					}
					u, _ := m["uid"].(string)
					n, _ := m["name"].(string)
					t, _ := m["type"].(string)
					if u != "" {
						uid[u] = cpRef{n, t}
					}
					// Only full objects (details-level full) are fed back; a
					// bare {uid,name,type} stub would shadow the dictionary's
					// real definition. Identity and application objects carry
					// no address anyway, so their stubs are safe and name the
					// reason a rule is conditional.
					idOrApp := t == "access-role" || strings.HasPrefix(t, "application-site")
					if n != "" && t != "" && (len(m) > 3 || idOrApp) {
						*inline = append(*inline, m)
					}
				}
			}
			for _, col := range []string{"action", "track"} {
				if m, ok := o[col].(map[string]any); ok {
					u, _ := m["uid"].(string)
					n, _ := m["name"].(string)
					if u != "" && n != "" {
						uid[u] = cpRef{n, ""}
					}
				}
			}
		}
	}
	walk(items)
}

func cpCellNames(v any, uid map[string]cpRef) []string {
	var out []string
	add := func(x any) {
		switch t := x.(type) {
		case string:
			if r, ok := uid[t]; ok && r.name != "" {
				out = append(out, r.name)
			} else {
				out = append(out, t)
			}
		case map[string]any:
			if n, _ := t["name"].(string); n != "" {
				out = append(out, n)
			}
		}
	}
	if arr, ok := v.([]any); ok {
		for _, x := range arr {
			add(x)
		}
	} else if v != nil {
		add(v)
	}
	return out
}

func cpAllAny(names []string, anyNames ...string) bool {
	for _, n := range names {
		l := strings.ToLower(n)
		ok := l == "any" || l == ""
		for _, a := range anyNames {
			ok = ok || l == strings.ToLower(a)
		}
		if !ok {
			return false
		}
	}
	return true
}

func cpRuleFlags(x *fwir.Context, r fwir.Rule, uid map[string]cpRef) ruleFlags {
	fl := ruleFlags{desc: r.Desc}
	var o map[string]any
	if err := json.Unmarshal([]byte(r.Raw), &o); err != nil {
		// Without the raw rule we cannot see its other columns: under-claim.
		fl.conditional = append(fl.conditional, "rule columns not available")
		return fl
	}
	action := strings.ToLower(strings.Join(cpCellNames(o["action"], uid), ""))
	switch action {
	case "ask", "inform", "user auth", "client auth", "session auth":
		// The connection is accepted once the user confirms or authenticates.
		fl.action = fwrule.Allow
		fl.conditional = append(fl.conditional, "UserCheck/auth action "+action)
	case "apply layer":
		fl.action = fwrule.Other
		fl.conditional = append(fl.conditional, "inline layer (Apply Layer)")
	}
	if il, ok := o["inline-layer"]; ok && il != nil {
		fl.action = fwrule.Other
		fl.conditional = append(fl.conditional, "inline layer (Apply Layer)")
	}
	if b, _ := o["source-negate"].(bool); b {
		fl.negSrc = true
	}
	if b, _ := o["destination-negate"].(bool); b {
		fl.negDst = true
	}
	if b, _ := o["service-negate"].(bool); b {
		fl.negSvc = true
	}
	if n := cpCellNames(o["time"], uid); !cpAllAny(n) {
		fl.conditional = append(fl.conditional, "time "+strings.Join(n, ","))
	}
	if n := cpCellNames(o["vpn"], uid); !cpAllAny(n, "Any Traffic") {
		fl.conditional = append(fl.conditional, "VPN "+strings.Join(n, ","))
	}
	if n := cpCellNames(o["content"], uid); !cpAllAny(n) {
		fl.conditional = append(fl.conditional, "content "+strings.Join(n, ","))
	}
	if n := cpCellNames(o["install-on"], uid); !cpAllAny(n, "Policy Targets") {
		fl.conditional = append(fl.conditional, "install-on "+strings.Join(n, ","))
	}
	fl.conditional = dedupeKeepOrder(fl.conditional)
	return fl
}

// -------------------------------------------------------------- flattener --

// ruleFlags is what a vendor adapter tells the flattener about one rule beyond
// the IR: conditions it carries, negated cells, an action override.
type ruleFlags struct {
	conditional            []string // human reasons the match is narrower than shown
	negSrc, negDst, negSvc bool
	action                 fwrule.Action // override; "" = from the IR
	desc                   string
}

type flattener struct {
	x           *fwir.Context
	ix          *fwir.ObjIndex
	vendor      string
	ifacePrefix string
	namePrefix  string
	captured    map[string]string // object name → captured detail

	rows      []fwrule.Rule
	fqdn      map[string]string // object → fqdn
	unknown   map[string]bool   // unresolved names
	capped    []string          // rules past maxRowsPerRule
	condRules []string          // "name (reasons)" for conditional rules
	total     int               // vendor rules flattened
	deepGroup []string          // groups past maxGroupDepth or cyclic
}

func newFlattener(x *fwir.Context, vendor string) *flattener {
	f := &flattener{x: x, ix: x.Objects.Index(), vendor: vendor, captured: map[string]string{},
		fqdn: map[string]string{}, unknown: map[string]bool{}}
	for _, c := range x.Captured {
		if c.Name != "" {
			f.captured[c.Name] = c.Detail
		}
	}
	return f
}

type svcKey struct{ proto, sport string }

func (f *flattener) rule(r fwir.Rule, fl ruleFlags) {
	name := r.Name
	if name == "" {
		name = "rule " + strconv.Itoa(r.Index)
	}
	name = f.namePrefix + name
	reasons := append([]string(nil), fl.conditional...)

	src, srcWhy := f.addrs(r.SrcAddrs)
	dst, dstWhy := f.addrs(r.DstAddrs)
	reasons = append(reasons, srcWhy...)
	reasons = append(reasons, dstWhy...)
	if fl.negSrc {
		src = []string{"!(" + refsString(r.SrcAddrs) + ")"}
		reasons = append(reasons, "negated source")
	}
	if fl.negDst {
		dst = []string{"!(" + refsString(r.DstAddrs) + ")"}
		reasons = append(reasons, "negated destination")
	}

	svcs, svcAny, svcWhy := f.services(r.Services)
	reasons = append(reasons, svcWhy...)
	if fl.negSvc {
		svcs, svcAny = nil, false
		svcs = map[svcKey][]string{{proto: "any", sport: ""}: {"!(" + svcRefsString(r.Services) + ")"}}
		reasons = append(reasons, "negated service")
	}

	action := fwrule.Deny
	if r.Action == "allow" {
		action = fwrule.Allow
	}
	if fl.action != "" {
		action = fl.action
	}
	reasons = dedupeKeepOrder(reasons)
	conditional := len(reasons) > 0
	desc := fl.desc
	if conditional {
		f.condRules = append(f.condRules, name+" ("+strings.Join(reasons, "; ")+")")
	}
	f.total++

	ifaces := f.zonePairs(r.SrcZones, r.DstZones)
	type protoRow struct {
		proto  string
		sports []string
		dports []string
	}
	var prs []protoRow
	if svcAny {
		prs = []protoRow{{proto: "any", sports: []string{"any"}, dports: []string{"any"}}}
	} else {
		keys := make([]svcKey, 0, len(svcs))
		for k := range svcs {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			if keys[i].proto != keys[j].proto {
				return keys[i].proto < keys[j].proto
			}
			return keys[i].sport < keys[j].sport
		})
		for _, k := range keys {
			sp := []string{"any"}
			if k.sport != "" {
				sp = splitVendorPorts(k.sport)
			}
			prs = append(prs, protoRow{proto: k.proto, sports: sp, dports: dedupeKeepOrder(svcs[k])})
		}
	}

	if len(prs) == 0 {
		prs = []protoRow{{proto: "any", sports: []string{"any"}, dports: []string{"(empty) " + svcRefsString(r.Services)}}}
		if !conditional {
			conditional = true
			f.condRules = append(f.condRules, name+" (empty service group)")
		}
	}

	base := fwrule.Rule{
		Index: r.Index, Name: name, Action: action, SrcAddrs: src, DstAddrs: dst,
		Enabled: r.Enabled, Log: r.Log, Desc: desc, Raw: r.Raw, Conditional: conditional,
	}
	if len(ifaces)*len(prs) > maxRowsPerRule {
		f.capped = append(f.capped, name)
		row := base
		row.Proto, row.SrcPorts, row.DstPorts = "any", []string{"any"}, []string{"any"}
		row.Iface = f.ifacePrefix
		row.Conditional = true
		f.rows = append(f.rows, row)
		return
	}
	for _, ifc := range ifaces {
		for _, pr := range prs {
			row := base
			row.Iface = ifc
			row.Proto = pr.proto
			row.SrcPorts = pr.sports
			row.DstPorts = pr.dports
			if pr.proto == "any" && len(pr.dports) == 1 && pr.dports[0] == "any" {
				row.SrcPorts, row.DstPorts = []string{"any"}, []string{"any"}
			}
			f.rows = append(f.rows, row)
		}
	}
}

// zonePairs maps zones to fwrule's Iface: "" when both sides are any (so the
// row is a wildcard and can cover any zone pair), "src>dst" otherwise. A
// one-sided any is kept literally — it then covers only the identical pair,
// which under-claims rather than invents a shadow.
func (f *flattener) zonePairs(srcZ, dstZ []string) []string {
	norm := func(z []string) []string {
		out := dedupeKeepOrder(z)
		for _, v := range out {
			if strings.EqualFold(v, "any") {
				return []string{"any"}
			}
		}
		if len(out) == 0 {
			return []string{"any"}
		}
		return out
	}
	var out []string
	for _, s := range norm(srcZ) {
		for _, d := range norm(dstZ) {
			if s == "any" && d == "any" {
				if f.ifacePrefix == "" {
					out = append(out, "")
				} else {
					out = append(out, f.ifacePrefix+"*")
				}
				continue
			}
			out = append(out, f.ifacePrefix+s+">"+d)
		}
	}
	// A Check Point layer prefix has no zone part: every rule in the layer
	// shares it, so rows compare within the layer only.
	if f.vendor == "checkpoint" && f.ifacePrefix != "" {
		return []string{f.ifacePrefix}
	}
	return dedupeKeepOrder(out)
}

// addrs resolves address refs to CIDR strings. Unresolvable refs (FQDN,
// dynamic or unknown objects) are kept by name and make the row conditional.
func (f *flattener) addrs(refs []fwir.Ref) ([]string, []string) {
	if len(refs) == 0 {
		return []string{"any"}, nil
	}
	var out, why []string
	for _, ref := range refs {
		if ref.IsAny() {
			return []string{"any"}, nil
		}
		got, w, isAny := f.resolveNet(string(ref), 0, map[string]bool{})
		if isAny {
			return []string{"any"}, nil
		}
		out = append(out, got...)
		why = append(why, w...)
	}
	if len(out) == 0 {
		// An empty group matches nothing; never let it read as "any".
		return []string{"(empty) " + refsString(refs)}, []string{"empty group " + refsString(refs)}
	}
	return dedupeKeepOrder(out), dedupeKeepOrder(why)
}

func (f *flattener) resolveNet(name string, depth int, seen map[string]bool) (out, why []string, isAny bool) {
	if fwir.Ref(name).IsAny() {
		return nil, nil, true
	}
	if g := f.ix.NetGroup(name); g != nil {
		if seen[name] || depth >= maxGroupDepth {
			f.deepGroup = append(f.deepGroup, name)
			return []string{name}, []string{"group " + name + " nested too deep or cyclic"}, false
		}
		if len(g.Members) == 0 {
			// A dynamic (tag-based) group has no static members in the
			// export; neither does a group left empty. Either way its real
			// match is not knowable here.
			f.unknown[name] = true
			if d, ok := f.captured[name]; ok {
				return []string{name}, []string{name + ": " + d}, false
			}
			return []string{name}, []string{"group " + name + " has no members"}, false
		}
		seen[name] = true
		defer delete(seen, name)
		for _, m := range g.Members {
			o, w, a := f.resolveNet(m, depth+1, seen)
			if a {
				return nil, nil, true
			}
			out = append(out, o...)
			why = append(why, w...)
		}
		return out, why, false
	}
	if n := f.ix.Net(name); n != nil {
		switch n.Kind {
		case fwir.NetFQDN:
			f.fqdn[name] = n.Value
			return []string{name}, []string{"FQDN object " + name}, false
		case fwir.NetRange:
			if ps, ok := rangePrefixes(n.Value, n.Value2); ok {
				return ps, nil, false
			}
		default:
			if p, ok := toPrefix(n.Value); ok {
				return []string{p}, nil, false
			}
		}
		f.unknown[name] = true
		return []string{name}, []string{"object " + name + " not resolvable"}, false
	}
	if p, ok := toPrefix(name); ok {
		return []string{p}, nil, false
	}
	if i := strings.IndexByte(name, '-'); i > 0 {
		if ps, ok := rangePrefixes(name[:i], name[i+1:]); ok {
			return ps, nil, false
		}
	}
	f.unknown[name] = true
	reason := "object " + name + " not defined in the export"
	if d, ok := f.captured[name]; ok {
		reason = name + ": " + d
	}
	return []string{name}, []string{reason}, false
}

// services resolves service refs into dst-port lists keyed by protocol and
// source port. any=true means the rule matches every service.
func (f *flattener) services(refs []fwir.SvcRef) (map[svcKey][]string, bool, []string) {
	out := map[svcKey][]string{}
	var why []string
	if len(refs) == 0 {
		return nil, true, nil
	}
	var add func(name string, depth int, seen map[string]bool) bool
	add = func(name string, depth int, seen map[string]bool) bool {
		ref := fwir.SvcRef(name)
		if ref.IsAny() {
			return true
		}
		if g := f.ix.SvcGroup(name); g != nil {
			if seen[name] || depth >= maxGroupDepth {
				f.deepGroup = append(f.deepGroup, name)
				why = append(why, "service group "+name+" nested too deep or cyclic")
				return true
			}
			seen[name] = true
			defer delete(seen, name)
			for _, m := range g.Members {
				if add(m, depth+1, seen) {
					return true
				}
			}
			return false
		}
		if s := f.ix.Svc(name); s != nil {
			return f.addSvc(out, s.Proto, s.Port, s.SrcPort, s.ICMPType, name, &why)
		}
		if b, ok := panBuiltinServices[name]; ok && f.vendor == "paloalto" {
			for _, p := range b {
				f.addSvc(out, p[0], p[1], "", "", name, &why)
			}
			return false
		}
		if proto, port, ok := ref.SplitSvcLiteral(); ok {
			return f.addSvc(out, proto, port, "", "", name, &why)
		}
		// Unknown service (an application in Check Point's service column, a
		// predefined object missing from the export): its match is some subset
		// of all traffic, so the row is treated as any-service and conditional.
		f.unknown[name] = true
		reason := "service " + name + " not defined in the export"
		if d, ok := f.captured[name]; ok {
			reason = name + ": " + d
		}
		why = append(why, reason)
		return true
	}
	for _, r := range refs {
		if add(string(r), 0, map[string]bool{}) {
			return nil, true, dedupeKeepOrder(why)
		}
	}
	return out, false, dedupeKeepOrder(why)
}

var panBuiltinServices = map[string][][2]string{
	"service-http":  {{"tcp", "80"}, {"tcp", "8080"}},
	"service-https": {{"tcp", "443"}},
}

// addSvc records one service object. Returns true when it means any service.
func (f *flattener) addSvc(out map[svcKey][]string, proto, port, sport, icmpType, name string, why *[]string) bool {
	proto = strings.ToLower(strings.TrimSpace(proto))
	switch proto {
	case "", "any", "ip":
		if !fwir.SvcRef(name).IsAny() && name != "" {
			// A named object with no protocol matches by expression (Check
			// Point service-other): some subset of all traffic.
			*why = append(*why, "service "+name+" matches by expression")
		}
		return true
	case "tcp-udp":
		f.addSvc(out, "tcp", port, sport, "", name, why)
		f.addSvc(out, "udp", port, sport, "", name, why)
		return false
	case "icmp", "icmp6", "ipv6-icmp":
		if icmpType != "" {
			*why = append(*why, "ICMP type "+icmpType+" ("+name+")")
		}
		k := svcKey{proto: proto}
		out[k] = append(out[k], "any")
		return false
	}
	k := svcKey{proto: proto, sport: normalizePortSpec(sport)}
	ports := splitVendorPorts(port)
	out[k] = append(out[k], ports...)
	return false
}

func (f *flattener) notes() []Note {
	var out []Note
	if len(f.condRules) > 0 {
		list := f.condRules
		more := ""
		if len(list) > 25 {
			more = fmt.Sprintf("; … and %d more", len(list)-25)
			list = list[:25]
		}
		out = append(out, Note{
			Check: "model.conditional_share", Severity: "info", Key: "cond|" + f.ifacePrefix,
			Title:  fmt.Sprintf("%d of %d rules (%d%%) carry conditions RuleHawk does not model", len(f.condRules), f.total, len(f.condRules)*100/f.total),
			Detail: strings.Join(list, "; ") + more,
			Fix:    "These rules were audited as conditional: never reported as covering another rule and never as an unconditional broad allow. Review them by hand.",
		})
	}
	if len(f.fqdn) > 0 {
		names := sortedKeys(f.fqdn)
		var parts []string
		for _, n := range names {
			parts = append(parts, n+" ("+f.fqdn[n]+")")
		}
		out = append(out, Note{
			Check: "model.fqdn_objects", Severity: "info", Key: "fqdn|" + f.ifacePrefix,
			Title:  fmt.Sprintf("%d FQDN object(s) not resolved — rules using them audited as conditional", len(names)),
			Detail: strings.Join(parts, ", "),
			Fix:    "RuleHawk does not resolve DNS (it makes no outbound connections). Rules that use these objects are never reported as covering another rule.",
		})
	}
	if len(f.unknown) > 0 {
		names := sortedKeys(f.unknown)
		out = append(out, Note{
			Check: "model.unresolved_objects", Severity: "low", Key: "unresolved|" + f.ifacePrefix,
			Title:  fmt.Sprintf("%d object(s) referenced by rules could not be resolved to addresses or ports", len(names)),
			Detail: strings.Join(names, ", "),
			Fix:    "Include the object definitions in the export (PAN-OS: the full set-format config; Check Point: use-object-dictionary true). Rules using them were audited as conditional.",
		})
	}
	if len(f.capped) > 0 {
		out = append(out, Note{
			Check: "model.expansion_cap", Severity: "low", Key: "cap|" + f.ifacePrefix,
			Title:  fmt.Sprintf("%d rule(s) expand past %d zone/protocol combinations — audited as one conditional row", len(f.capped), maxRowsPerRule),
			Detail: strings.Join(f.capped, ", "),
		})
	}
	if len(f.deepGroup) > 0 {
		out = append(out, Note{
			Check: "model.group_depth", Severity: "low", Key: "depth|" + f.ifacePrefix,
			Title:  "Group nesting too deep or cyclic — affected rules audited as conditional",
			Detail: strings.Join(dedupeKeepOrder(f.deepGroup), ", "),
		})
	}
	return out
}

// ----------------------------------------------------------------- helpers --

// appendOffset appends one rulebase's rows after another's, shifting their
// rule numbers past the previous rulebase so every number names one rule.
// With a single rulebase the numbers are the vendor's own positions.
func appendOffset(all, rows []fwrule.Rule) []fwrule.Rule {
	off := 0
	for _, r := range all {
		if r.Index > off {
			off = r.Index
		}
	}
	for _, r := range rows {
		r.Index += off
		all = append(all, r)
	}
	return all
}

func toPrefix(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked().String(), true
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return netip.PrefixFrom(a, a.BitLen()).String(), true
	}
	return "", false
}

// rangePrefixes converts an IPv4 range to the minimal list of CIDRs. IPv6
// ranges are kept as one opaque "a-b" string (exact-match only).
func rangePrefixes(lo, hi string) ([]string, bool) {
	a, err1 := netip.ParseAddr(strings.TrimSpace(lo))
	b, err2 := netip.ParseAddr(strings.TrimSpace(hi))
	if err1 != nil || err2 != nil || a.Is4() != b.Is4() {
		return nil, false
	}
	if !a.Is4() {
		return []string{a.String() + "-" + b.String()}, true
	}
	x, y := v4u(a), v4u(b)
	if x > y {
		return nil, false
	}
	var out []string
	for x <= y {
		size := 32
		for size > 0 {
			mask := uint64(1)<<(33-size) - 1
			if uint64(x)&mask != 0 || uint64(x)+mask > uint64(y) {
				break
			}
			size--
		}
		out = append(out, netip.PrefixFrom(u4v(x), size).String())
		next := uint64(x) + uint64(1)<<(32-size)
		if next > 0xffffffff {
			break
		}
		x = uint32(next)
	}
	return out, true
}

func v4u(a netip.Addr) uint32 {
	b := a.As4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

func u4v(x uint32) netip.Addr {
	return netip.AddrFrom4([4]byte{byte(x >> 24), byte(x >> 16), byte(x >> 8), byte(x)})
}

// splitPorts turns a vendor port spec ("80,443", "1000-2000", ">1023",
// "<1024", "") into fwrule port strings.
func splitVendorPorts(spec string) []string {
	spec = strings.TrimSpace(spec)
	if spec == "" || spec == "any" || spec == "0-65535" || spec == "1-65535" {
		return []string{"any"}
	}
	var out []string
	for _, p := range strings.FieldsFunc(spec, func(r rune) bool { return r == ',' || r == ' ' }) {
		out = append(out, normalizePortSpec(p))
	}
	if len(out) == 0 {
		return []string{"any"}
	}
	return out
}

func normalizePortSpec(p string) string {
	p = strings.TrimSpace(p)
	switch {
	case p == "":
		return ""
	case strings.HasPrefix(p, ">"):
		if n, err := strconv.Atoi(strings.TrimPrefix(p, ">")); err == nil {
			return strconv.Itoa(n+1) + "-65535"
		}
	case strings.HasPrefix(p, "<"):
		if n, err := strconv.Atoi(strings.TrimPrefix(p, "<")); err == nil && n > 1 {
			return "1-" + strconv.Itoa(n-1)
		}
	}
	return p
}

func refsString(refs []fwir.Ref) string {
	if len(refs) == 0 {
		return "any"
	}
	s := make([]string, len(refs))
	for i, r := range refs {
		s[i] = string(r)
	}
	return strings.Join(s, ",")
}

func svcRefsString(refs []fwir.SvcRef) string {
	if len(refs) == 0 {
		return "any"
	}
	s := make([]string, len(refs))
	for i, r := range refs {
		s[i] = string(r)
	}
	return strings.Join(s, ",")
}

func dedupeKeepOrder(ss []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range ss {
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
