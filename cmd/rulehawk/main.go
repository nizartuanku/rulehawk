// rulehawk is the RuleHawk product binary: firewall config auditing on Sentinel
// Core.
//
//	rulehawk                     # dashboard on 127.0.0.1:8426
//	rulehawk -webhook <url>      # push new findings to a webhook
//	rulehawk -export-file /var/log/hexward/rulehawk.ndjson   # for Wazuh, Splunk UF, Elastic
//	rulehawk -hec-url https://splunk:8088 -hec-token-file hec.token
//
// Upload a firewall config (iptables/nftables, Cisco ASA, pfSense/OPNsense, or
// Fortinet) and RuleHawk audits it for shadowed and duplicate rules, overly
// permissive allows, hygiene problems, and — once you set a baseline — drift.
package main

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	_ "github.com/mattn/go-sqlite3" // dev driver; release swaps to modernc.org/sqlite

	"github.com/nizartuanku/hexward-core/hfs"
	"github.com/nizartuanku/rulehawk/license"
	"github.com/nizartuanku/rulehawk/notify"
	"github.com/nizartuanku/rulehawk/rulehawk"
	"github.com/nizartuanku/rulehawk/sched"
	"github.com/nizartuanku/rulehawk/store"
	"github.com/nizartuanku/rulehawk/web"
)

// issuerPublicKeyB64 is baked in at build time by the release process.
// Empty → every key invalid → permanent free edition (this open-source build).
var issuerPublicKeyB64 = ""

// rulehawkTierLimits: free = 1 config, Pro = 25, Team = unlimited.
var rulehawkTierLimits = map[license.Tier]license.Limits{
	license.TierFree: {MaxTargets: 1, RetentionDays: 30, Channels: []string{"webhook", "syslog", "file", "splunk-hec"}},
	license.TierPro: {MaxTargets: 25, RetentionDays: 365,
		Channels: []string{"webhook", "syslog", "file", "splunk-hec", "email", "slack", "telegram"}, CustomInterval: true, ScanNow: true},
	license.TierTeam: {MaxTargets: 0, RetentionDays: 0,
		Channels:  []string{"webhook", "syslog", "file", "splunk-hec", "email", "slack", "telegram", "pagerduty", "teams"},
		MultiUser: true, CustomInterval: true, ScanNow: true},
}

func main() {
	listen := flag.String("listen", "127.0.0.1:8426", "dashboard listen address")
	dbPath := flag.String("db", "rulehawk.db", "SQLite database path")
	licFile := flag.String("license", "rulehawk-license.key", "license key file")
	chf := registerChannelFlags(flag.CommandLine)
	aiURL := flag.String("ai-assist-url", os.Getenv("RULEHAWK_AI_ASSIST_URL"), "optional hexward-ai sidecar URL for AI-narrated explanations, e.g. http://127.0.0.1:8435 (off when empty)")
	aiKeyFile := flag.String("ai-assist-key-file", os.Getenv("RULEHAWK_AI_ASSIST_KEY_FILE"), "API key file for a dedicated AI host or your own OpenAI-compatible endpoint (Pro/Team)")
	aiLang := flag.String("ai-assist-lang", os.Getenv("RULEHAWK_AI_ASSIST_LANG"), "language of AI explanations: en (default) or id")
	aiNoThinking := flag.Bool("ai-assist-no-thinking", os.Getenv("RULEHAWK_AI_ASSIST_NO_THINKING") == "1", "disable reasoning mode (Qwen3 enterprise profiles)")
	flag.Parse()

	db, err := sql.Open("sqlite3", *dbPath)
	if err != nil {
		fatal("open database: " + err.Error())
	}
	st, err := store.NewSQLiteStore(db)
	if err != nil {
		fatal(err.Error())
	}
	cfgStore, err := rulehawk.NewSQLiteStore(db)
	if err != nil {
		fatal(err.Error())
	}
	engine := store.NewEngine(st)

	module := rulehawk.New(cfgStore)
	scheduler := sched.New(engine, sched.Config{})
	if err := scheduler.Register(module); err != nil {
		fatal(err.Error())
	}
	modID := module.Describe().ID

	// Restore saved configs (by name) before Start so each re-audits on boot.
	if saved, err := st.ListSavedTargets(modID); err == nil {
		for _, raw := range saved {
			if _, err := scheduler.AddTarget(modID, raw); err != nil {
				fmt.Fprintf(os.Stderr, "rulehawk: skipping saved config %q: %v\n", raw, err)
			}
		}
	}

	var pub ed25519.PublicKey
	if issuerPublicKeyB64 != "" {
		if b, err := base64.StdEncoding.DecodeString(issuerPublicKeyB64); err == nil {
			pub = ed25519.PublicKey(b)
		}
	}
	server := web.NewServer(module.Describe(), st, scheduler, pub, *licFile)

	aiAssist, aiErr := web.NewAIAssist(web.AIConfig{URL: *aiURL, KeyFile: *aiKeyFile, Language: *aiLang, NoThinking: *aiNoThinking})
	if aiErr != nil {
		fmt.Fprintln(os.Stderr, "rulehawk: "+aiErr.Error())
		os.Exit(2)
	}
	server.AI = aiAssist
	if aiAssist != nil {
		fmt.Fprintf(os.Stderr, "rulehawk: AI Assist on — explanations from %s (language %s)\n", aiAssist.Endpoint, aiAssist.Language)
	}
	server.Targets = st
	server.TierLimits = rulehawkTierLimits

	console := &rulehawk.Console{
		Store: cfgStore,
		Caps:  func() int { return server.EffectiveLimits().MaxTargets },
		OnSaved: func(name string) error {
			if _, err := scheduler.AddTarget(modID, name); err != nil {
				return err
			}
			return st.SaveTarget(modID, name, name)
		},
		OnDelete: func(name string) error {
			if err := st.DeleteTarget(modID, name); err != nil {
				return err
			}
			return scheduler.CloseTarget(modID, name)
		},
	}
	server.ExtraRoutes = console.Register

	exportMeta := hfs.Meta{Product: modID, Version: module.Describe().Version, Host: hostname()}
	channels, err := chf.build(exportMeta)
	if err != nil {
		fmt.Fprintln(os.Stderr, "rulehawk: "+err.Error())
		os.Exit(2)
	}
	server.ExportMeta = exportMeta
	server.ExportEvidence = chf.evidenceMode()
	if len(channels) > 0 {
		disp := notify.NewDispatcher(notify.Config{}, channels...)
		notify.BindScheduler(scheduler, disp)
		defer disp.Close()
	}

	// Up to 0.2.0, deleting a config left its findings open. Close those now.
	if err := closeOrphans(st, cfgStore, scheduler, modID); err != nil {
		fmt.Fprintln(os.Stderr, "rulehawk: closing findings of deleted configs: "+err.Error())
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := scheduler.Start(ctx); err != nil {
		fatal(err.Error())
	}

	httpSrv := &http.Server{Addr: *listen, Handler: server.Handler()}
	go func() {
		<-ctx.Done()
		sc, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		httpSrv.Shutdown(sc)
		scheduler.Stop()
	}()

	fmt.Printf("RuleHawk %s — %s edition\n", module.Describe().Version, server.Activation().Tier)
	fmt.Printf("Dashboard: http://%s\n", *listen)
	if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		fatal(err.Error())
	}
}

// closeOrphans resolves open findings whose config no longer exists.
func closeOrphans(findings store.Store, configs rulehawk.Store, s *sched.Scheduler, modID string) error {
	open, err := findings.ListOpen(modID)
	if err != nil {
		return err
	}
	done := map[string]bool{}
	for _, r := range open {
		if done[r.Target] {
			continue
		}
		done[r.Target] = true
		if _, exists, err := configs.GetConfig(r.Target); err != nil {
			return err
		} else if !exists {
			if err := s.CloseTarget(modID, r.Target); err != nil {
				return err
			}
		}
	}
	return nil
}

func fatal(msg string) {
	fmt.Fprintln(os.Stderr, "rulehawk: "+msg)
	os.Exit(1)
}
