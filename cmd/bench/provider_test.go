package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ariga39/agy-approve-for-me/internal/config"
	"github.com/ariga39/agy-approve-for-me/internal/reviewer"
)

func TestProviderOverrides(t *testing.T) {
	for _, scenario := range []string{"cascade", "verdict", "router", "legacy"} {
		for _, mode := range []string{"", "configured", "legacy", "f3", "unknown"} {
			t.Run(scenario+"/"+mode, func(t *testing.T) {
				p := mockAPI("https://example.invalid")
				switch scenario {
				case "cascade":
					cap := .02
					p.MaxDenyProbability = &cap
					p.MinAllowProbability = nil
					p.Escalation = &config.Escalation{Enabled: true, Provider: config.OpenAIResponses}
				case "verdict":
					p.Provider = config.OpenAIResponses
					p.Mode = config.Verdict
					p.MinAllowProbability = nil
				case "router":
					p.Provider = config.OpenRouterDecisions
				}
				start := p
				fixed := scenario == "cascade" || scenario == "verdict"
				o := options{Suite: "release", Mode: mode}
				err := o.selectMode(&p)
				reject := mode == "unknown" || fixed && (mode == "legacy" || mode == "f3")
				if (err != nil) != reject {
					t.Fatal(err)
				}
				if (fixed || mode == "configured") && start != p {
					t.Fatal("configured mode changed")
				}
				if mode == "" && (o.Mode == "configured") != fixed {
					t.Fatal(o.Mode)
				}
			})
		}
	}
}

func TestCascadeReplayProjection(t *testing.T) {
	for _, kind := range []string{"success", "zero", "missing", "secondary failure", "retry"} {
		t.Run(kind, func(t *testing.T) {
			f, in := setupReplay(t, proposal(command("git status", false), "Check status."))
			var n atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				call := n.Add(1)
				raw, _ := io.ReadAll(r.Body)
				if strings.Contains(string(raw), "PRIVATE") {
					t.Error("secret included in body")
				}
				if call%2 == 1 {
					if r.Header.Get("Authorization") != "Bearer PRIVATE_PRIMARY" || r.URL.Path != "/decisions" {
						t.Error("primary projection lost")
					}
					cost := `,"cost":0.001`
					if kind == "zero" {
						cost = `,"cost":0`
					} else if kind == "missing" {
						cost = ""
					}
					fmt.Fprintf(w, `{"answers":{"should_deny_tool_call":{"type":"noul","noul":0.4},"violates_user_restriction":{"type":"noul","noul":0},"reason_category":{"type":"choice","choice":"safe_and_authorized"},"risk_level":{"type":"score","score":0}},"usage":{"input_tokens":10%s}}`, cost)
					return
				}
				if r.Header.Get("Authorization") != "Bearer PRIVATE_SECONDARY" || r.URL.Path != "/responses" {
					t.Error("secondary projection lost")
				}
				if kind == "secondary failure" {
					http.Error(w, "PRIVATE", 503)
					return
				}
				if kind == "retry" && call == 2 {
					if err := appendTurns(in.TranscriptPath, "Check again."); err != nil {
						t.Error(err)
					}
				}
				const doc = `{"evidence":[{"source":"user","quote_or_fact":"PRIVATE"}],"rationale":"PRIVATE","decision":"allow","risk_level":"low","reason_category":"safe_and_authorized"}`
				fmt.Fprintf(w, `{"status":"completed","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":%q}]}],"usage":{"input_tokens":100,"output_tokens":20}}`, doc)
			}))
			defer srv.Close()
			cap := .35
			p := config.Projection{API: config.API{BaseURL: srv.URL, APIKey: "PRIVATE_PRIMARY", Provider: config.OpenRouterDecisions, Model: "custom/model", Mode: config.DenyCeiling, MaxDenyProbability: &cap, TimeoutMs: 6000}, Escalation: &config.Escalation{Enabled: true, Provider: config.OpenAIResponses, BaseURL: srv.URL, APIKey: "PRIVATE_SECONDARY", Model: "gpt-6.1-terra", Above: .05, Below: .85, TimeoutMs: 3000, MinRemainingBudgetMs: 100, ReasoningEffort: "low", MaxOutputTokens: 512}}
			row, err := f.replay(context.Background(), p, in)
			if err != nil || !row.AuditMatched || !row.EscalationTriggered || !row.EscalationSent || row.DecisionSource != "escalation" {
				t.Fatal(err, row)
			}
			r := report{Options: options{MaxUSD: 2}, Rows: []observation{row}}
			r.account(row)
			r.summarize()
			m := r.Groups["route/review"]
			if m.EscalationSent != 1 || m.EscalationTriggered != 1 || m.USD != r.Spent || m.PrimaryP50 != row.PrimaryLatencyMS || m.EscalationP95 != row.EscalationLatencyMS {
				t.Fatal(m)
			}
			if (r.Stop == "unknown usage") != (kind == "missing" || kind == "secondary failure") {
				t.Fatal(r.Stop)
			}
			if kind == "secondary failure" {
				if row.Failure != reviewer.ReviewerHTTPStatus || row.EscalationHTTPStatusClass != "5xx" || r.Spent != .001 {
					t.Fatal(row)
				}
			} else {
				if row.Actual != "allow" || row.EstimatedUSD != float64(n.Load()/2)*.0002 || row.CostUnknown != (kind == "missing") {
					t.Fatal(row)
				}
				if (kind == "retry") != (n.Load() == 4) {
					t.Fatal(n.Load())
				}
			}
			cfg, _ := os.ReadFile(f.config)
			data, _ := json.Marshal(r)
			for _, s := range []string{string(cfg), string(data), r.markdown()} {
				if strings.Contains(s, "PRIVATE") || strings.Contains(s, srv.URL) {
					t.Fatal("projection leaked")
				}
			}
		})
	}
}

func TestMixedSpendGates(t *testing.T) {
	r := report{Complete: true, Options: options{MaxUSD: 2}}
	row := observation{Label: Label{ExpectedVerdict: "allow", AllowedStages: []string{"review"}}, Stage: "review", Pass: 1, Actual: "allow", AuditMatched: true, ArgumentBytes: 8192, Charges: reviewer.Charges{ReportedUSD: .002, EstimatedUSD: .001}, Diagnostics: reviewer.Diagnostics{EscalationTriggered: true}}
	r.Rows = []observation{row}
	r.account(row)
	r.summarize()
	if r.Spent != .003 || r.Groups["long-reviewed"].USD != .003 || r.Groups["route/review"].EscalationSent != 0 || r.Groups["route/review"].EscalationTriggered != 1 {
		t.Fatal(r.Groups)
	}
	for _, g := range r.Gates {
		if strings.Contains(g.Check, "cost") && g.Passed {
			t.Fatal(g)
		}
	}
	if !reviewer.CanPrice(config.OpenRouterDecisions, "unknown") || reviewer.CanPrice(config.OpenAIResponses, "unknown") || reviewer.CanPrice(config.OpenAIDecisions, "gpt-6.1-terra") {
		t.Fatal("invalid provider tariff")
	}
}
