package fwparse

import (
	"testing"

	"github.com/nizartuanku/rulehawk/fwrule"
)

func checks(t *testing.T, vendor, cfg, check string) int {
	t.Helper()
	res, err := Parse(vendor, cfg)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, is := range fwrule.Analyze(res.Rules) {
		if is.Check == check {
			n++
		}
	}
	return n
}

// `show running-config access-list` prints every ACL on the device. A rule in
// one ACL must never be reported as covered by a rule in another.
func TestASARulesInDifferentACLsNeverCompete(t *testing.T) {
	for name, cfg := range map[string]string{
		"deny any in one ACL, permit in another": "access-list OUTSIDE extended deny ip any any log\n" +
			"access-list INSIDE extended permit tcp 10.1.0.0 255.255.0.0 host 10.0.0.9 eq 445\n",
		"permit in one ACL, deny in another": "access-list INSIDE extended permit ip 10.1.0.0 255.255.0.0 any log\n" +
			"access-list DMZ extended deny ip host 10.1.2.3 any log\n",
	} {
		if n := checks(t, "cisco-asa", cfg, "rule.shadowed"); n != 0 {
			t.Errorf("%s: %d shadow findings across ACLs, want 0", name, n)
		}
	}
	same := "access-list DMZ extended permit ip 10.1.0.0 255.255.0.0 any log\naccess-list DMZ extended deny ip host 10.1.2.3 any log\n"
	if n := checks(t, "cisco-asa", same, "rule.shadowed"); n != 1 {
		t.Errorf("same ACL: %d shadow findings, want 1", n)
	}
	dup := "access-list A extended deny ip any any\naccess-list B extended deny ip any any\n"
	if n := checks(t, "cisco-asa", dup, "rule.duplicate"); n != 0 {
		t.Errorf("the closing deny of two ACLs is not a duplicate, got %d", n)
	}
}

func TestIptablesChainsAndTablesNeverCompete(t *testing.T) {
	cfg := "*nat\n-A INPUT -j ACCEPT\nCOMMIT\n*filter\n-A INPUT -s 10.9.9.9/32 -j DROP\n-A INPUT -j DROP\n-A FORWARD -s 10.1.0.0/16 -j ACCEPT\nCOMMIT\n"
	if n := checks(t, "iptables", cfg, "rule.shadowed"); n != 0 {
		t.Errorf("%d shadow findings across tables or chains, want 0", n)
	}
	same := "*filter\n-A INPUT -s 10.1.0.0/16 -j ACCEPT\n-A INPUT -s 10.1.2.3/32 -j DROP\nCOMMIT\n"
	if n := checks(t, "iptables", same, "rule.shadowed"); n != 1 {
		t.Errorf("same chain: %d shadow findings, want 1", n)
	}
}

// Removing the closing deny of one ACL widens access even when another ACL
// still ends with the same line.
func TestDriftSeesARuleRemovedFromOneOfTwoACLs(t *testing.T) {
	base, _ := Parse("cisco-asa", "access-list A extended deny ip any any\naccess-list B extended deny ip any any\n")
	cur, _ := Parse("cisco-asa", "access-list B extended deny ip any any\n")
	d := fwrule.Drift(base.Rules, cur.Rules)
	if len(d) != 1 || d[0].Severity != "medium" {
		t.Fatalf("drift = %+v, want one medium removal", d)
	}
}
