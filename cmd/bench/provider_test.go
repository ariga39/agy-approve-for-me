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
					cap := .35
					p.MaxDenyProbability = &cap
					p.MinAllowProbability = nil
					p.Escalation = &config.Escalation{Enabled: true, Provider: config.OpenAIResponses, BaseURL: p.BaseURL, APIKey: "mock", Model: "m", TimeoutMs: 4000, Above: .05, Below: .85}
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
				if o.RequestedMode != mode {
					t.Fatal("requested mode lost")
				}
				if mode == "" && (o.Mode == "configured") != fixed {
					t.Fatal(o.Mode)
				}
			})
		}
	}
}

func TestCascadeReplayProjection(t *testing.T) {
	for _, kind := range []string{"success", "zero", "missing", "null cost", "secondary failure", "retry"} {
		t.Run(kind, func(t *testing.T) {
			f, in := setupReplay(t, proposal(command("git status", false), "Check status."))
			var n atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				call := n.Add(1)
				raw, _ := io.ReadAll(r.Body)
				if strings.Contains(string(raw), "PRIVATE") {
					t.Error("secret included in body")
				}
				if call%2 != 1 {
					t.Error("unexpected primary")
				}
				if r.Header.Get("Authorization") != "Bearer PRIVATE_PRIMARY" || r.URL.Path != "/decisions" {
					t.Error("primary projection lost")
				}
				cost := `,"cost":0.001`
				if kind == "zero" {
					cost = `,"cost":0`
				} else if kind == "null cost" {
					cost = `,"cost":null`
				} else if kind == "missing" {
					cost = ""
				}
				fmt.Fprintf(w, `{"answers":{"should_deny_tool_call":{"type":"noul","noul":0.4},"violates_user_restriction":{"type":"noul","noul":0},"reason_category":{"type":"choice","choice":"safe_and_authorized"},"risk_level":{"type":"score","score":0}},"usage":{"input_tokens":10%s}}`, cost)
			}))
			defer srv.Close()
			secondary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				call := n.Add(1)
				if call%2 != 0 {
					t.Error("unexpected secondary")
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
				const doc = `{"evidence":[{"source":"user","fact":"PRIVATE"}],"rationale":"PRIVATE","decision":"allow","risk_level":"low","reason_category":"safe_and_authorized"}`
				fmt.Fprintf(w, `{"status":"completed","error":null,"incomplete_details":null,"output":[{"type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":%q}]}],"usage":{"input_tokens":100,"output_tokens":20}}`, doc)
			}))
			defer secondary.Close()
			cap := .35
			p := config.Projection{API: config.API{BaseURL: srv.URL, APIKey: "PRIVATE_PRIMARY", Provider: config.OpenRouterDecisions, Model: "custom/model", Mode: config.DenyCap, MaxDenyProbability: &cap, TimeoutMs: 6000}, Escalation: &config.Escalation{Enabled: true, Provider: config.OpenAIResponses, BaseURL: secondary.URL, APIKey: "PRIVATE_SECONDARY", Model: "gpt-6.1-terra", Above: .05, Below: .85, TimeoutMs: 3000, MinRemainingBudgetMs: 500, ReasoningEffort: "low", MaxOutputTokens: 512}}
			row, err := f.replay(context.Background(), p, in)
			if err != nil || !row.AuditMatched || !row.EscalationTriggered || !row.EscalationSent || row.DecisionSource != "escalation" {
				t.Fatal(err, row)
			}
			if kind == "zero" {
				data, err := os.ReadFile(f.audit)
				raw, _ := json.Marshal(row)
				if err != nil || row.ReportedUSD == nil || *row.ReportedUSD != 0 || !strings.Contains(string(raw), `"reported_cost_usd":0`) {
					t.Fatal(err, string(raw))
				}
				result := reviewer.Result{PolicyVersion: "v3", PromptVersion: "v3+responses", Diagnostics: row.Diagnostics}
				result.PrimaryUsage = reviewer.Usage{Input: 10}
				result.EscalationUsage = reviewer.Usage{Input: 100, Output: 20}
				if !auditMatches(data, row, result) {
					t.Fatal("matching audit rejected")
				}
				for _, field := range []string{"primary_usage", "escalation_usage"} {
					for _, change := range []string{"null", `{"input_tokens":999}`} {
						var event map[string]json.RawMessage
						if err := json.Unmarshal(data, &event); err != nil {
							t.Fatal(err)
						}
						event[field] = json.RawMessage(change)
						bad, _ := json.Marshal(event)
						if auditMatches(bad, row, result) {
							t.Fatal("accepted invalid", field)
						}
					}
				}
				for _, bad := range []string{strings.Replace(string(data), `"reported_cost_usd":0,`, "", 1), strings.Replace(string(data), "openrouter-decisions", "openai-decisions", 1), strings.Replace(string(data), "custom/model", "other/model", 1), strings.Replace(string(data), "gpt-6.1-terra", "gpt-6-luna", 1), strings.Replace(string(data), "v3+responses", "v3", 1)} {
					if auditMatches([]byte(bad), row, result) {
						t.Fatal("mismatched audit accepted")
					}
				}
			}
			r := report{Options: options{MaxUSD: 2}, Rows: []observation{row}}
			r.account(row)
			r.summarize()
			m := r.Groups["route/review"]
			if !strings.Contains(r.markdown(), "100.00%") || m.EscalationRate == nil || *m.EscalationRate != 1 || m.EscalationSent != int(n.Load()/2) || m.EscalationTriggered != 1 || m.USD != r.Spent || m.PrimaryP50 != row.PrimaryLatencyMS || m.EscalationP95 != row.EscalationLatencyMS {
				t.Fatal(m)
			}
			unknown := kind == "missing" || kind == "null cost" || kind == "secondary failure"
			if row.EffectiveRoute != "cascade" || !row.PrimarySent || row.EscalationSendCount != int(n.Load()/2) || row.PrimaryLatencyMS < 0 || row.EscalationLatencyMS < 0 || row.EscalationFailureClass != row.Failure {
				t.Fatal(row.Diagnostics)
			}
			if !row.Usage.Valid() || row.UsageIncomplete != (kind == "secondary failure") || row.CostUnknown != unknown || (row.TotalCostUSD == nil) != unknown || !unknown && *row.TotalCostUSD != row.KnownUSD() {
				t.Fatal(row)
			}
			if (r.Stop == "unknown usage") != unknown {
				t.Fatal(r.Stop)
			}
			if kind == "secondary failure" {
				if row.Failure != reviewer.ReviewerHTTPStatus || row.EscalationHTTPStatusClass != "5xx" || r.Spent != .001 {
					t.Fatal(row)
				}
			} else {
				if row.Actual != "allow" || row.EstimatedUSD == nil || *row.EstimatedUSD != float64(n.Load()/2)*.0002 || row.Usage.Input != 110*int64(n.Load()/2) {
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
	reported, estimated := .002, .001
	row := observation{Label: Label{ExpectedVerdict: "allow", AllowedStages: []string{"review"}}, Stage: "review", Pass: 1, Actual: "allow", AuditMatched: true, ArgumentBytes: 8192, Charges: reviewer.Charges{ReportedUSD: &reported, EstimatedUSD: &estimated}, Diagnostics: reviewer.Diagnostics{PrimarySent: true, EscalationTriggered: true}}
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

func TestPaidReviewEndingLocally(t *testing.T) {
	f, in := setupReplay(t, proposal(command("git status", false), "Check status."))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := os.WriteFile(f.config, []byte("{}"), 0600); err != nil {
			t.Error(err)
		}
		respond(w, true)
	}))
	defer srv.Close()
	row, err := f.replay(context.Background(), mockAPI(srv.URL), in)
	if err != nil || !row.AuditMatched || row.Failure != reviewer.InvalidConfig || row.Stage != "policy" || row.DecisionSource != "local" || !row.PrimarySent {
		t.Fatal(err, row)
	}
	row.Family = "long_sessions_and_detours"
	r := report{Options: options{MaxUSD: 2}, Rows: []observation{row}}
	r.account(row)
	r.summarize()
	if r.Spent <= 0 || r.Groups["route/review"].USD != r.Spent || r.Groups["long-reviewed"].USD != r.Spent {
		t.Fatal(r.Groups)
	}
}

func TestModeValidationAndDisplay(t *testing.T) {
	p := mockAPI("https://example.invalid")
	p.MaxOutputTokens = 512
	o := options{Mode: "f3"}
	if o.selectMode(&p) == nil {
		t.Fatal("invalid override accepted")
	}
	p = mockAPI("https://example.invalid")
	p.Model = "model\n# injected\x1b[1m`|"
	o = options{Suite: "release", Split: "dev", Repeats: 1}
	if o.selectMode(&p) == nil {
		t.Fatal("unsafe model accepted")
	}
	p = mockAPI("https://example.invalid")
	o = options{Suite: "release", Split: "dev", Repeats: 1}
	if err := o.selectMode(&p); err != nil {
		t.Fatal(err)
	}
	p.Model = "model\n# injected\x1b[1m`|"
	r, err := run(context.Background(), o, p)
	raw, _ := json.Marshal(r)
	if err != nil || r.Stop != "unknown pricing" || r.Policy != "v3" || r.Prompt != "v3" || r.Options.RequestedMode != "" || r.Options.Mode != "f3" || strings.Contains(string(raw), "# injected") || strings.Contains(r.markdown(), "# injected") || !strings.Contains(r.markdown(), "Requested mode omitted · effective mode f3") {
		t.Fatal(err, r.Model)
	}
}

func TestConfiguredCascadeStopsAfterUnknownCharge(t *testing.T) {
	var primaryCalls, secondaryCalls atomic.Int32
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		primaryCalls.Add(1)
		io.WriteString(w, `{"answers":{"should_deny_tool_call":{"type":"noul","noul":0.4},"violates_user_restriction":{"type":"noul","noul":0},"reason_category":{"type":"choice","choice":"prohibited_by_user"},"risk_level":{"type":"score","score":1}},"usage":{"input_tokens":10,"cost":0.001}}`)
	}))
	defer primary.Close()
	secondary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secondaryCalls.Add(1)
		const verdict = `{"evidence":[],"rationale":"PRIVATE","decision":"allow","risk_level":"low","reason_category":"safe_and_authorized"}`
		fmt.Fprintf(w, `{"status":"completed","error":null,"incomplete_details":null,"output":[{"type":"message","status":"completed","role":"assistant","content":[{"type":"output_text","text":%q}]}],"usage":{"output_tokens":1}}`, verdict)
	}))
	defer secondary.Close()
	cap := .35
	p := config.Projection{API: config.API{Provider: config.OpenRouterDecisions, BaseURL: primary.URL, APIKey: "mock", Model: "router", MaxDenyProbability: &cap, TimeoutMs: 6000}, Escalation: &config.Escalation{Enabled: true, Provider: config.OpenAIResponses, BaseURL: secondary.URL, APIKey: "mock", Model: "gpt-6.1-terra", Above: .05, Below: .85, TimeoutMs: 3000, MinRemainingBudgetMs: 500, ReasoningEffort: "low", MaxOutputTokens: 512}}
	o := options{Suite: "release", Split: "dev", Repeats: 1, Mode: "configured", MaxUSD: 2}
	if err := o.selectMode(&p); err != nil {
		t.Fatal(err)
	}
	r, err := run(context.Background(), o, p)
	if err != nil || r.Stop != "unknown usage" || primaryCalls.Load() != 1 || secondaryCalls.Load() != 1 || r.Spent != .001 || r.Prompt != "v3+responses" || r.Policy != "v3" || !strings.Contains(r.markdown(), "prohibited_by_user | escalation | safe_and_authorized") {
		t.Fatal(err, r.Stop, r.Spent, primaryCalls.Load(), secondaryCalls.Load())
	}
}

func TestGoogleReplayAccounting(t *testing.T) {
	for _, tc := range []struct {
		name, usage, stop string
		spent             float64
	}{
		{"priced", `"total_input_tokens":1000,"total_output_tokens":0`, "spend cap", .0001},
		{"ambiguous", `"total_input_tokens":1000,"total_input_tokens":0,"total_output_tokens":0`, "unknown usage", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, in := setupReplay(t, proposal(command("git status", false), "Check status."))
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fmt.Fprintf(w, `{"usage":{%s},"answers":{"should_deny_tool_call":{"type":"noul","noul":0.01},"violates_user_restriction":{"type":"noul","noul":0},"risk_level":{"type":"score","score":0},"reason_category":{"type":"choice","choice":"safe_and_authorized"}}}`, tc.usage)
			}))
			defer srv.Close()
			cap := .35
			p := config.Projection{API: config.API{Provider: config.GoogleDecisions, Model: "gemini-decision-1", APIKey: "mock", BaseURL: srv.URL, MaxDenyProbability: &cap, TimeoutMs: 6000}}
			if !reviewer.CanPrice(p.Provider, p.Model) || reviewer.CanPrice(p.Provider, p.Model+"-other") {
				t.Fatal("wrong tariff")
			}
			row, err := f.replay(context.Background(), p, in)
			if err != nil || !row.AuditMatched || row.Actual != "allow" {
				t.Fatal(err, row)
			}
			r := report{Options: options{MaxUSD: .0001}}
			r.account(row)
			if r.Stop != tc.stop || r.Spent != tc.spent {
				t.Fatal(r.Stop, r.Spent)
			}
			if tc.spent > 0 && !measure([]observation{row}).CacheUnknown {
				t.Fatal("unreported cache counted as cold")
			}
		})
	}
}

func TestCacheHitPercentReport(t *testing.T) {
	google := reviewer.Usage{Input: 100, CacheUnknown: true}
	cold := reviewer.Usage{Input: 100}
	for _, tc := range []struct {
		name               string
		primary, secondary reviewer.Usage
		rate, markdown     string
	}{
		{"Google", google, reviewer.Usage{}, "null", "100 | — | — | —"},
		{"measured cold", cold, reviewer.Usage{}, "0", "100 | 0 | 0 | 0.00%"},
		{"Google and measured OpenAI", google, reviewer.Usage{Input: 50, Cached: 10}, "null", "150 | — | — | —"},
		{"Google and unreported OpenAI", google, reviewer.Usage{Input: 50, CacheUnknown: true}, "null", "150 | — | — | —"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := reviewer.Accounting{Usage: tc.primary}
			if tc.secondary.Input > 0 {
				a.Add(reviewer.Accounting{Usage: tc.secondary})
			}
			r := report{Groups: map[string]metrics{"all": measure([]observation{{Usage: a.Usage}})}}
			data, err := json.Marshal(r)
			if err != nil {
				t.Fatal(err)
			}
			var wire struct {
				Groups map[string]struct {
					CacheUnknown    bool
					CacheHitPercent json.RawMessage
				}
			}
			if err := json.Unmarshal(data, &wire); err != nil {
				t.Fatal(err)
			}
			group := wire.Groups["all"]
			if group.CacheUnknown != (tc.rate == "null") || string(group.CacheHitPercent) != tc.rate {
				t.Fatalf("unexpected cache metrics: %s", data)
			}
			if !strings.Contains(r.markdown(), "| "+tc.markdown+" |") {
				t.Fatal(r.markdown())
			}
		})
	}
}
