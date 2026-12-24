package main

import (
	"testing"

	"github.com/nizartuanku/rulehawk/core"
	"github.com/nizartuanku/rulehawk/rulehawk"
	"github.com/nizartuanku/rulehawk/sched"
	"github.com/nizartuanku/rulehawk/store"
)

// A database written by 0.2.0 can hold open findings of deleted configs.
func TestCloseOrphansOnlyTouchesDeletedConfigs(t *testing.T) {
	findings, configs := store.NewMemStore(), rulehawk.NewMemStore()
	mod := rulehawk.New(configs)
	info := mod.Describe()
	engine := store.NewEngine(findings)
	for _, name := range []string{"deleted", "kept"} {
		f := core.Finding{
			Fingerprint: core.Fingerprint(info.ID, name, "rule.shadowed", "x"), Target: name,
			Check: "rule.shadowed", Title: "t", Severity: core.SeverityHigh, Remediation: "r",
		}
		if _, err := engine.Reconcile(info, name, []core.Finding{f}); err != nil {
			t.Fatal(err)
		}
	}
	if err := configs.PutConfig(rulehawk.Config{Name: "kept", Vendor: "cisco-asa", Current: "x"}); err != nil {
		t.Fatal(err)
	}
	s := sched.New(engine, sched.Config{})
	if err := s.Register(mod); err != nil {
		t.Fatal(err)
	}
	if err := closeOrphans(findings, configs, s, info.ID); err != nil {
		t.Fatal(err)
	}
	open, _ := findings.ListOpen(info.ID)
	if len(open) != 1 || open[0].Target != "kept" {
		t.Fatalf("open = %+v, want only the finding of the kept config", open)
	}
}
