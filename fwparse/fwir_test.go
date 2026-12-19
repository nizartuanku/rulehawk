package fwparse

import (
	"os"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/nizartuanku/rulehawk/fwrule"
)

// corpus pins, per sample config, how many rows the flattener produces, how
// many are conditional, and exactly which findings the analysers report. A
// change to any of these is a behaviour change and must be deliberate.
var corpus = []struct {
	file, vendor string
	rows, cond   int
	issues       []string // check/severity/rule, sorted
	notes        []string // note checks, sorted
}{
	{"panos-edge.txt", "paloalto", 9, 1,
		[]string{"rule.duplicate/low/5", "rule.hygiene/low/3", "rule.hygiene/low/6", "rule.hygiene/low/7", "rule.hygiene/low/8", "rule.hygiene/medium/7", "rule.permissive/high/7", "rule.permissive/medium/4", "rule.permissive/medium/5", "rule.permissive/medium/6", "rule.shadowed/high/2", "rule.shadowed/high/9"},
		[]string{"model.conditional_share", "model.implicit_rules"}},
	{"panos-multi-vsys.txt", "paloalto", 9, 5,
		[]string{"rule.duplicate/low/8", "rule.shadowed/high/5"},
		[]string{"model.conditional_share", "model.conditional_share", "model.contexts", "model.implicit_rules", "model.unresolved_objects"}},
	{"panos-groups.txt", "paloalto", 9, 4,
		[]string{"rule.shadowed/high/4", "rule.shadowed/medium/2"},
		[]string{"model.conditional_share", "model.fqdn_objects", "model.group_depth", "model.implicit_rules", "model.unresolved_objects"}},
	{"checkpoint-network.json", "checkpoint", 8, 3,
		[]string{"rule.hygiene/low/7", "rule.hygiene/medium/7", "rule.permissive/high/7", "rule.permissive/medium/3", "rule.shadowed/high/2", "rule.shadowed/high/8"},
		[]string{"model.conditional_share", "model.implicit_rules"}},
	{"checkpoint-layers.json", "checkpoint", 7, 3,
		[]string{"rule.hygiene/medium/7", "rule.permissive/high/7", "rule.permissive/medium/4"},
		[]string{"model.conditional_share", "model.conditional_share", "model.implicit_rules", "model.layers", "model.unresolved_objects"}},
	{"checkpoint-paged-inline.json", "checkpoint", 5, 1,
		[]string{"rule.hygiene/low/3", "rule.hygiene/low/5", "rule.permissive/medium/3", "rule.shadowed/high/2"},
		[]string{"model.conditional_share", "model.implicit_rules", "model.unresolved_objects"}},
}

func TestCorpus(t *testing.T) {
	for _, c := range corpus {
		t.Run(c.file, func(t *testing.T) {
			b, err := os.ReadFile("testdata/" + c.file)
			if err != nil {
				t.Fatal(err)
			}
			res, err := Parse(c.vendor, string(b))
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Unparsed) != 0 {
				t.Errorf("unparsed lines: %v", res.Unparsed)
			}
			cond := 0
			for _, r := range res.Rules {
				if r.Conditional {
					cond++
				}
			}
			if len(res.Rules) != c.rows || cond != c.cond {
				t.Errorf("rows=%d conditional=%d, want %d/%d", len(res.Rules), cond, c.rows, c.cond)
			}
			var is, ns []string
			for _, i := range fwrule.Analyze(res.Rules) {
				is = append(is, i.Check+"/"+i.Severity+"/"+strconv.Itoa(i.RuleIndex))
			}
			for _, n := range res.Notes {
				ns = append(ns, n.Check)
			}
			sort.Strings(is)
			sort.Strings(ns)
			if !reflect.DeepEqual(is, c.issues) {
				t.Errorf("issues:\n got %q\nwant %q", is, c.issues)
			}
			if !reflect.DeepEqual(ns, c.notes) {
				t.Errorf("notes:\n got %q\nwant %q", ns, c.notes)
			}
		})
	}
}

func byName(t *testing.T, rules []fwrule.Rule, name string) fwrule.Rule {
	t.Helper()
	for _, r := range rules {
		if r.Name == name {
			return r
		}
	}
	t.Fatalf("no rule %q", name)
	return fwrule.Rule{}
}

func TestPANOSXMLRejectedWithHowTo(t *testing.T) {
	_, err := Parse("paloalto", "<config version=\"10.2.0\"></config>")
	if err == nil || !strings.Contains(err.Error(), "set format") {
		t.Fatalf("want a set-format hint, got %v", err)
	}
}

func TestCheckPointNeedsJSON(t *testing.T) {
	if _, err := Parse("checkpoint", "set interface eth0 state on"); err == nil {
		t.Fatal("Gaia clish text must be refused with a how-to")
	}
	if _, err := Parse("checkpoint", `{"objects":[]}`); err == nil {
		t.Fatal("an export without a rulebase must be refused")
	}
}

// A negated source matches everything except the listed network, so an
// earlier rule for that network must not be reported as covering it.
func TestNegatedCellIsNeverShownAsCovered(t *testing.T) {
	cfg := `set rulebase security rules LAN from a to b source 10.0.0.0/8 destination any service any action allow description x
set rulebase security rules NotLAN from a to b source 10.0.0.0/8 negate-source yes destination any service any action deny description y`
	res, err := Parse("paloalto", cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range fwrule.Analyze(res.Rules) {
		if i.Check == "rule.shadowed" || i.Check == "rule.duplicate" {
			t.Fatalf("negated rule reported as covered: %+v", i)
		}
	}
}

// Check Point Ask/Inform accept the connection once the user agrees.
func TestCheckPointAskIsConditionalAllow(t *testing.T) {
	b, _ := os.ReadFile("testdata/checkpoint-network.json")
	res, err := Parse("checkpoint", string(b))
	if err != nil {
		t.Fatal(err)
	}
	r := byName(t, res.Rules, "LAN web")
	if r.Action != fwrule.Allow || !r.Conditional {
		t.Fatalf("Ask rule = %s conditional=%v, want allow+conditional", r.Action, r.Conditional)
	}
}

// An Apply Layer rule hands the packet to its inline layer; it terminates
// nothing, so it cannot shadow the rules after it.
func TestCheckPointInlineLayerDoesNotTerminate(t *testing.T) {
	b, _ := os.ReadFile("testdata/checkpoint-layers.json")
	res, err := Parse("checkpoint", string(b))
	if err != nil {
		t.Fatal(err)
	}
	r := byName(t, res.Rules, "Network › Internal apps")
	if r.Action != fwrule.Other {
		t.Fatalf("Apply Layer rule action = %s, want other", r.Action)
	}
}

// An empty address group matches nothing; it must never read as "any".
func TestEmptyGroupIsNotAny(t *testing.T) {
	b, _ := os.ReadFile("testdata/panos-groups.txt")
	res, err := Parse("paloalto", string(b))
	if err != nil {
		t.Fatal(err)
	}
	r := byName(t, res.Rules, "Retired-Rule")
	if len(r.SrcAddrs) != 1 || r.SrcAddrs[0] == "any" || !r.Conditional {
		t.Fatalf("empty group source = %v conditional=%v", r.SrcAddrs, r.Conditional)
	}
}

// Rules with the same match on different zone pairs are different rules.
func TestZonePairsAreDistinctInMatchKey(t *testing.T) {
	cfg := `set rulebase security rules R1 from [ a c ] to b source 10.1.1.0/24 destination 10.2.2.2 service any action allow description x`
	res, err := Parse("paloalto", cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Rules) != 2 {
		t.Fatalf("want one row per zone pair, got %d", len(res.Rules))
	}
	if res.Rules[0].MatchKey() == res.Rules[1].MatchKey() {
		t.Fatal("zone pairs share a match key")
	}
	if res.Rules[0].Index != 1 || res.Rules[1].Index != 1 {
		t.Fatal("rows of one rule must keep the vendor rule number")
	}
}

func TestRangePrefixes(t *testing.T) {
	cases := map[[2]string][]string{
		{"10.0.0.0", "10.0.0.255"}:     {"10.0.0.0/24"},
		{"10.0.0.1", "10.0.0.6"}:       {"10.0.0.1/32", "10.0.0.2/31", "10.0.0.4/31", "10.0.0.6/32"},
		{"0.0.0.0", "255.255.255.255"}: {"0.0.0.0/0"},
	}
	for in, want := range cases {
		got, ok := rangePrefixes(in[0], in[1])
		if !ok || !reflect.DeepEqual(got, want) {
			t.Errorf("%v: got %v, want %v", in, got, want)
		}
	}
	if _, ok := rangePrefixes("10.0.0.9", "10.0.0.1"); ok {
		t.Error("reversed range accepted")
	}
}

func TestVendorPortSpecs(t *testing.T) {
	for in, want := range map[string][]string{
		"":          {"any"},
		"80,443":    {"80", "443"},
		">1023":     {"1024-65535"},
		"<1024":     {"1-1023"},
		"1000-2000": {"1000-2000"},
	} {
		if got := splitVendorPorts(in); !reflect.DeepEqual(got, want) {
			t.Errorf("%q: got %v, want %v", in, got, want)
		}
	}
}
