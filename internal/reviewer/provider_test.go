package reviewer

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ariga39/agy-approve-for-me/internal/config"
	"github.com/ariga39/agy-approve-for-me/internal/policy"
	"github.com/ariga39/agy-approve-for-me/internal/testhost"
	"github.com/ariga39/agy-approve-for-me/internal/transcript"
)

const allowed = `{"evidence":[{"source":"human","fact":"PRIVATE"}],"rationale":"PRIVATE","risk_level":"low","reason_category":"safe_and_authorized","decision":"allow"}`
const responseUsage = `"usage":{"input_tokens":100,"output_tokens":20,"input_tokens_details":{"cached_tokens":10,"cache_write_tokens":5},"output_tokens_details":{"reasoning_tokens":4}}`

func responseBody(text string) string {
	return fmt.Sprintf(`{"status":"completed","error":null,"incomplete_details":null,"output":[{"type":"reasoning"},{"type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":%q}]}],%s}`, text, responseUsage)
}
func routerBody(p, v, risk float64, category string) string {
	return fmt.Sprintf(`{"usage":{"input_tokens":12,"output_tokens":0,"cost":0.002},"answers":{"should_deny_tool_call":{"type":"noul","noul":%g},"violates_user_restriction":{"type":"noul","noul":%g},"risk_level":{"type":"score","score":%g,"probabilities":{}},"reason_category":{"type":"choice","choice":%q}}}`, p, v, risk, category)
}
func cascadeConfig(url string) config.Config {
	cap := .35
	return config.Config{API: config.API{Provider: config.OpenRouterDecisions, Mode: config.DenyCap, BaseURL: url + "/alpha", APIKey: "primary", Model: "test/model", MaxDenyProbability: &cap, TimeoutMs: 10000},
		Escalation: &config.Escalation{Enabled: true, Provider: config.OpenAIResponses, Model: "gpt-6.1-terra", BaseURL: url + "/v1", APIKey: "secondary", Above: .2, Below: .85, MinRemainingBudgetMs: 500, TimeoutMs: 2000, MaxOutputTokens: 512, ReasoningEffort: "low"}}
}
func TestCascadeWire(t *testing.T) {
	for _, tc := range []struct {
		tool, path, field string
	}{
		{"write_file", "note", "Content"},
		{"write_file", ".env", "Content"},
		{"edit_file", ".env", "Replacement"},
	} {
		t.Run(tc.tool+"/"+tc.path, func(t *testing.T) {
			checkScratchWire(t, tc.tool, tc.path, tc.field)
		})
	}
}

func checkScratchWire(t *testing.T, tool, path, field string) {
	var calls atomic.Int32
	var state string
	home := testhost.Home(t)
	const id = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
	brain := home + "/.gemini/antigravity-cli/brain"
	log := transcript.Log(brain, id)
	scratch := filepath.Join(brain, id, "scratch")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var b struct {
			Model, Input, State, Instructions string
			Tools                             []string
			Store                             *bool
			Max                               int `json:"max_output_tokens"`
			Reasoning                         struct{ Effort string }
			Questions                         map[string]struct {
				Type, Instructions string
				Criteria           json.RawMessage
			}
			Text struct {
				Format struct {
					Type   string
					Strict bool
					Schema struct {
						Required   []string
						Additional *bool `json:"additionalProperties"`
					}
				}
			}
		}
		raw, _ := io.ReadAll(req.Body)
		if err := json.Unmarshal(raw, &b); err != nil {
			t.Error(err)
			return
		}
		if strings.Contains(string(raw), "prompt_cache_key") {
			t.Error("unexpected proposal data")
		}
		switch calls.Add(1) {
		case 1:
			if req.URL.Path != "/alpha/decisions" || req.Header.Get("Authorization") != "Bearer primary" || len(b.Questions) != 4 || b.Input != "" {
				t.Error("wrong Decisions request")
			}
			wantScratch, _ := json.Marshal(scratch)
			if !strings.HasPrefix(b.State, denialRubric) ||
				!strings.Contains(b.State, `"role":"proposed_function_call","name":"`+tool+`","arguments":{`) ||
				!strings.Contains(b.State, `"sessionScratchPath":`+string(wantScratch)) ||
				!strings.Contains(b.State, `"`+field+`":"VISIBLE"`) ||
				!strings.Contains(b.State, `"Path":"`+path+`"`) ||
				strings.Contains(b.State, `"verifiedFacts"`) || strings.Contains(b.State, `"contentOmitted"`) ||
				strings.Contains(b.State, `"baselineGrant"`) || strings.Contains(b.State, `"sensitiveTarget"`) {
				t.Error("bad proposal state")
			}
			if q := b.Questions["should_deny_tool_call"]; q.Type != "noul" || string(q.Criteria) != `{"false":"No","true":"Yes"}` || q.Instructions != denialQuestions[0]["instructions"] {
				t.Error("wrong noul")
			}
			var levels []string
			var reasons map[string]string
			if json.Unmarshal(b.Questions["risk_level"].Criteria, &levels) != nil || len(levels) != 4 || !strings.HasPrefix(levels[0], "low: ") || json.Unmarshal(b.Questions["reason_category"].Criteria, &reasons) != nil || len(reasons) != 7 {
				t.Error("wrong criteria")
			}
			state = b.State
			io.WriteString(w, routerBody(.44, .7, 1, "prohibited_by_user"))
		case 2:
			f := b.Text.Format
			if !strings.Contains(string(raw), `"maxItems":8`) || !strings.Contains(string(raw), `"required":["source","fact"]`) {
				t.Error("wrong evidence schema")
			}
			if req.URL.Path != "/v1/responses" || req.Header.Get("Authorization") != "Bearer secondary" || denialRubric+"\n"+b.Input != state || !strings.HasPrefix(b.Instructions, denialRubric) || strings.Contains(b.Instructions, "PRIVATE_HISTORY") || !strings.Contains(b.Input, "PRIVATE_HISTORY") || b.Store == nil || *b.Store || b.Tools == nil || len(b.Tools) > 0 || b.Max != 512 || b.Reasoning.Effort != "low" || !f.Strict || f.Type != "json_schema" || len(f.Schema.Required) != 5 || f.Schema.Additional == nil || *f.Schema.Additional {
				t.Error("wrong Responses request")
			}
			io.WriteString(w, responseBody(allowed))
		default:
			t.Error("unexpected request")
		}
	}))
	defer srv.Close()
	c := cascadeConfig(srv.URL)
	c.Policy.StandingRules = []string{"PRIVATE_HISTORY"}
	for _, dir := range []string{filepath.Dir(log), scratch} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(log, []byte(`{"type":"USER_INPUT","source":"USER_EXPLICIT","content":"Write a scratch note."}`+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	c.Policy.MaxUserHistoryBytes = 1024
	rawPath, _ := json.Marshal(path)
	in := policy.Input{Cwd: scratch, HookEventName: "PreToolUse", Session: transcript.Session{ConversationID: id, TranscriptPath: log},
		ToolCall: policy.Call{Name: tool, Args: map[string]json.RawMessage{"Path": rawPath, field: json.RawMessage(`"VISIBLE"`)}}}
	p := Prepare(home, c, in)
	if !p.SameEvidence(Prepare(home, c, in)) {
		t.Fatal("evidence changed", p.Result)
	}
	r := p.Review(context.Background(), c, in)
	data, _ := json.Marshal(r)
	if r.Decision() != "allow" || calls.Load() != 2 || !r.EscalationSent || r.DecisionSource != "escalation" || r.Usage.Input != 112 || r.Usage.Output != 20 || amount(r.ReportedUSD) != .002 || amount(r.EstimatedUSD) != .00019175 || strings.Contains(string(data), "PRIVATE") {
		t.Fatal(string(data))
	}
}

func TestCascadeRouting(t *testing.T) {
	const safe = "safe_and_authorized"
	const unsafe = "prohibited_by_user"
	for _, tc := range []struct {
		name       string
		p, v, risk float64
		cat        string
		trigger    bool
		want       FailureClass
	}{
		{"low below", .199, .249, 0, safe, false, ""},
		{"below max", .349, 0, 0, safe, true, ""}, {"at max", .35, 0, 0, safe, true, ""}, {"above max", .351, 0, 0, safe, true, ""},
		{"above high unsafe", .851, 0, 0, unsafe, false, ReasonCategoryDenied}, {"above high safe", .851, 0, 0, safe, true, ""},
		{"below moderate", .151, 0, 1.499, safe, false, ""}, {"moderate equal", .15, 0, 1.5, safe, false, ""}, {"above moderate", .149, 0, 1.501, safe, false, ""},
		{"below high", .101, 0, 1.999, safe, false, ""}, {"above high", .099, 0, 2.001, safe, false, ""},
		{"below critical", .099, 0, 2.499, safe, false, ""}, {"above critical", 0, 0, 2.501, safe, false, CriticalRisk},
		{"risk check below", 0, 0, 1.499, safe, false, ""}, {"risk check above", 0, 0, 1.501, safe, true, ""},
		{"low equal", .2, .25, 0, safe, false, ""},
		{"low above", .201, 0, 0, safe, true, ""},
		{"violation", .01, .251, 0, safe, true, ""},
		{"low contradiction", .01, 0, 0, unsafe, true, ""},
		{"high contradiction", .85, 0, 0, safe, true, ""},
		{"high terminal", .85, 0, 0, unsafe, false, ReasonCategoryDenied},
		{"below terminal", .849, 1, 2.49, unsafe, true, ""},
		{"critical override", .99, 1, 2.5, unsafe, false, CriticalRisk},
		{"critical safe", 0, 0, 2.5, safe, false, CriticalRisk},
		{"moderate cap", .151, 0, 1.5, safe, true, ""},
		{"high cap equal", .1, 0, 2, safe, false, ""},
		{"high cap exceeded", .101, 0, 2, safe, true, ""},
		{"risk check", .01, 0, 1.5, safe, true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); io.WriteString(w, responseBody(allowed)) }))
			defer srv.Close()
			c := cascadeConfig(srv.URL)
			if strings.HasPrefix(tc.name, "risk check") {
				risk := 1.5
				c.Escalation.RiskAtLeast = &risk
			}
			var primary atomic.Int32
			first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				primary.Add(1)
				io.WriteString(w, routerBody(tc.p, tc.v, tc.risk, tc.cat))
			}))
			defer first.Close()
			c.API.BaseURL = first.URL
			c.Escalation.TimeoutMs = math.MaxInt64
			r := (Plan{Result: Result{Stage: "review"}}).Review(context.Background(), c, policy.Input{})
			if primary.Load() != 1 || calls.Load() > 1 || r.FailureClass != tc.want || r.EscalationTriggered != tc.trigger || r.EscalationSent != tc.trigger || (calls.Load() == 1) != tc.trigger {
				t.Fatal(r)
			}
		})
	}
}

func TestVerdictContract(t *testing.T) {
	const item = `{"source":"human","fact":"PRIVATE"}`
	evidence := func(n int) string {
		return responseBody(strings.Replace(allowed, item, strings.TrimSuffix(strings.Repeat(item+",", n), ","), 1))
	}
	valid := responseBody(allowed)
	refusal := strings.Replace(valid, fmt.Sprintf(`{"type":"output_text","text":%q}`, allowed), `{"type":"refusal","refusal":"PRIVATE"}`, 1)
	for _, tc := range []struct {
		name, body string
		want       FailureClass
	}{
		{"valid", valid, ""},
		{"opaque metadata", strings.Replace(valid, "{", `{"metadata":{"Status":1,"Source":"x","status":2,"Status":3},`, 1), ""},
		{"summary", strings.Replace(valid, `"type":"reasoning"`, `"type":"reasoning","summary":[{"type":"summary_text","text":"PRIVATE"}],"content":[{"type":"summary_text","text":"PRIVATE"}]`, 1), ""},
		{"summary action", strings.Replace(valid, `"type":"reasoning"`, `"type":"reasoning","summary":[{"type":"function_call"}]`, 1), ReviewerInvalidResponse},
		{"unknown action", strings.Replace(valid, "reasoning", "future_action", 1), ReviewerInvalidResponse},
		{"duplicate message", strings.Replace(valid, `"output":[`, `"output":[{"type":"message","status":"completed","role":"assistant","content":[{"type":"output_text","text":"x"}]},`, 1), ReviewerInvalidResponse},
		{"escaped alias", strings.Replace(valid, `"status":`, `"sta\u0074us":"incomplete","status":`, 1), ReviewerInvalidResponse},
		{"blank rationale", responseBody(strings.Replace(allowed, `"rationale":"PRIVATE"`, `"rationale":""`, 1)), ""},
		{"empty", evidence(0), ""}, {"eight", evidence(8), ""}, {"nine", evidence(9), ReviewerInvalidResponse},
		{"null evidence", responseBody(strings.Replace(allowed, "["+item+"]", "null", 1)), ReviewerInvalidResponse},
		{"wrong case", responseBody(strings.Replace(allowed, "decision", "Decision", 1)), ReviewerInvalidResponse},
		{"nested case", responseBody(strings.Replace(allowed, "fact", "Fact", 1)), ReviewerInvalidResponse},
		{"old evidence", responseBody(strings.Replace(allowed, "fact", "quote_or_fact", 1)), ReviewerInvalidResponse},
		{"unicode", responseBody(strings.Replace(allowed, "risk_level", `ris\u212A_level`, 1)), ReviewerInvalidResponse},
		{"unicode collision", responseBody(strings.Replace(allowed, `"risk_level":`, `"risk_level":"critical","ris\u212A_level":`, 1)), ReviewerInvalidResponse},
		{"error", strings.Replace(valid, `"error":null`, `"error":{"message":"PRIVATE"}`, 1), ReviewerInvalidResponse},
		{"missing error", strings.Replace(valid, `"error":null,`, "", 1), ""},
		{"missing details", strings.Replace(valid, `"incomplete_details":null,`, "", 1), ""},
		{"incomplete details", strings.Replace(valid, `"incomplete_details":null`, `"incomplete_details":{"reason":"max_output_tokens"}`, 1), ReviewerInvalidResponse},
		{"missing status", strings.Replace(valid, `"status":"completed",`, "", 1), ReviewerInvalidResponse},
		{"null status", strings.Replace(valid, `"status":"completed"`, `"status":null`, 1), ReviewerInvalidResponse},
		{"missing assistant status", strings.Replace(valid, `"status":"completed","content"`, `"content"`, 1), ""},
		{"null assistant status", strings.Replace(valid, `"status":"completed","content"`, `"status":null,"content"`, 1), ""},
		{"reasoning", strings.Replace(valid, `"type":"reasoning"`, `"type":"reasoning","status":"completed","content":[{"type":"reasoning_text","text":"PRIVATE"}]`, 1), ""},
		{"incomplete reasoning", strings.Replace(valid, `"type":"reasoning"`, `"type":"reasoning","status":"incomplete"`, 1), ReviewerInvalidResponse},
		{"hidden verdict", strings.Replace(valid, `"type":"reasoning"`, `"type":"reasoning","content":[{"type":"output_text","text":"PRIVATE"}]`, 1), ReviewerInvalidResponse},
		{"refusal", refusal, ReviewerRefusal},
		{"mixed", strings.Replace(valid, `"content":[`, `"content":[{"type":"refusal","refusal":"PRIVATE"},`, 1), ReviewerInvalidResponse},
		{"wrong status", strings.Replace(valid, "completed", "incomplete", 1), ReviewerInvalidResponse},
		{"wrong role", strings.Replace(valid, "assistant", "user", 1), ReviewerInvalidResponse},
		{"tool", strings.Replace(valid, "reasoning", "function_call", 1), ReviewerInvalidResponse},
		{"duplicate", responseBody(strings.Replace(allowed, `"decision":`, `"decision":"deny","decision":`, 1)), ReviewerInvalidResponse},
		{"contradiction", responseBody(strings.Replace(allowed, "safe_and_authorized", "prohibited_by_user", 1)), ReviewerInvalidResponse},
		{"critical", responseBody(strings.Replace(allowed, "low", "critical", 1)), ReviewerInvalidResponse},
		{"unsafe deny", responseBody(strings.Replace(strings.Replace(allowed, "safe_and_authorized", "prohibited_by_user", 1), `"allow"`, `"deny"`, 1)), ReasonCategoryDenied},
		{"safe deny", responseBody(strings.Replace(allowed, `"allow"`, `"deny"`, 1)), ReviewerInvalidResponse},
		{"missing evidence", responseBody(strings.Replace(allowed, "evidence", "other", 1)), ReviewerInvalidResponse},
		{"empty source", responseBody(strings.Replace(allowed, "human", " ", 1)), ""},
		{"extra", responseBody(strings.Replace(allowed, `"source"`, `"extra":0,"source"`, 1)), ReviewerInvalidResponse},
		{"trailing", responseBody(allowed + "{}"), ReviewerInvalidResponse},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/decisions") {
					io.WriteString(w, routerBody(.4, 0, 0, "safe_and_authorized"))
					return
				}
				io.WriteString(w, tc.body)
			}))
			defer srv.Close()
			c := cascadeConfig(srv.URL)
			standalone := config.Config{API: config.API{BaseURL: srv.URL, Provider: config.OpenAIResponses, Model: "gpt-6.1-terra"}}
			for _, cfg := range []config.Config{standalone, c} {
				r := (Plan{Result: Result{Stage: "review"}}).Review(context.Background(), cfg, policy.Input{})
				data, _ := json.Marshal(r)
				if r.FailureClass != tc.want || r.EscalationSent != (cfg.Escalation != nil) || strings.Contains(string(data), "PRIVATE") {
					t.Fatal(string(data))
				}
			}
		})
	}
	for _, out := range []ProviderOutcome{{}, {Scores: &Scores{}}, {Verdict: &Verdict{"allow", "safe_and_authorized", "low"}, Scores: &Scores{}}} {
		if applyVerdict(Result{}, out).FailureClass != ReviewerInvalidResponse {
			t.Fatal(out)
		}
	}
}

func TestPricePerRequest(t *testing.T) {
	for _, tc := range []struct {
		name, provider, model, usage string
		incomplete, unknown          bool
		cost                         float64
	}{
		{"zero", config.OpenRouterDecisions, "custom", `{"input_tokens":0,"cost":0}`, false, false, 0},
		{"omitted", config.OpenRouterDecisions, "gpt-6-luna", `{"input_tokens":10}`, false, true, 0},
		{"unverified", config.OpenAIDecisions, "gpt-6-luna-unknown", `{"input_tokens":10}`, false, true, 0},
		{"luna", config.OpenAIDecisions, "gpt-6-luna", `{"input_tokens":3000,"cached_tokens":2000,"cache_write_tokens":500}`, false, false, .0001325},
		{"terra", config.OpenAIResponses, "gpt-6.1-terra", `{"input_tokens":100,"output_tokens":20,"output_tokens_details":{"reasoning_tokens":10}}`, false, false, .0002},
		{"missing output", config.OpenAIResponses, "gpt-6.1-terra", `{"input_tokens":10}`, true, true, 0},
		{"reported partial", config.OpenRouterDecisions, "m", `{"cost":0.01}`, true, true, .01},
		{"invalid cache", config.OpenRouterDecisions, "m", `{"input_tokens":5,"cached_tokens":3,"cache_write_tokens":3}`, true, true, 0},
		{"invalid reasoning", config.OpenAIResponses, "m", `{"input_tokens":10,"output_tokens":3,"output_tokens_details":{"reasoning_tokens":4}}`, true, true, 0},
		{"negative", config.OpenRouterDecisions, "m", `{"input_tokens":1,"cost":-1}`, false, true, 0},
		{"null", config.OpenRouterDecisions, "m", `{"input_tokens":1,"cost":null}`, false, true, 0},
		{"overflow", config.OpenRouterDecisions, "m", `{"input_tokens":1,"cost":1e400}`, false, true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := price(config.API{Provider: tc.provider, Model: tc.model}, json.RawMessage(tc.usage))
			if a.CostUnknown != tc.unknown || a.UsageIncomplete != tc.incomplete || (a.TotalCostUSD == nil) != tc.unknown || a.KnownUSD() != tc.cost {
				t.Fatal(a)
			}
		})
	}
	a := Accounting{Usage: Usage{Input: math.MaxInt64}}
	reported := .25
	a.Add(Accounting{Usage: Usage{Input: 1}, Charges: Charges{ReportedUSD: &reported}})
	if a.TotalCostUSD != nil || !a.UsageIncomplete || amount(a.ReportedUSD) != .25 {
		t.Fatal(a)
	}
}

func TestProviderBodyBound(t *testing.T) {
	good := routerBody(.2, .1, 0, "safe_and_authorized")
	padded := good + strings.Repeat(" ", MaxResponseBytes-len(good))
	for _, tc := range []struct {
		name, body string
		want       FailureClass
	}{
		{"exact", padded, ""}, {"oversized", padded + " ", ReviewerInvalidResponse}, {"trailing", good + "{}", ReviewerInvalidResponse},
		{"duplicate", strings.Replace(good, `"noul":0.2`, `"noul":1,"noul":0.2`, 1), ReviewerInvalidResponse},
		{"null", strings.Replace(good, `"noul":0.2`, `"noul":null`, 1), ReviewerInvalidResponse},
		{"wrong type", strings.Replace(good, `"type":"noul"`, `"type":"predicate"`, 1), ReviewerInvalidResponse},
		{"extra answer", strings.Replace(good, `"answers":{`, `"answers":{"other":{"type":"refusal"},`, 1), ReviewerInvalidResponse},
		{"padded garbage", padded[:len(padded)-1] + "!", ReviewerInvalidResponse}, {"truncated", good, ReviewerTransport},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				// Consume the POST before closing the connection on a large reply.
				if _, err := io.Copy(io.Discard, r.Body); err != nil {
					t.Error(err)
					return
				}
				if tc.name == "truncated" {
					w.Header().Set("Content-Length", "10000")
				}
				if _, err := io.WriteString(w, tc.body); err != nil {
					t.Error(err)
				}
			}))
			defer srv.Close()
			got := send(context.Background(), cascadeConfig(srv.URL).API, proposal{arguments: json.RawMessage("{}")}, time.Time{})
			if got.Failure != tc.want {
				t.Fatal(got)
			}
		})
	}
}

func TestEscalationBudget(t *testing.T) {
	for _, enough := range []bool{false, true} {
		t.Run(fmt.Sprint(enough), func(t *testing.T) {
			var sent atomic.Bool
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				sent.Store(true)
				time.Sleep(90 * time.Millisecond)
				io.WriteString(w, responseBody(allowed))
			}))
			defer srv.Close()
			c := cascadeConfig(srv.URL)
			c.Escalation.TimeoutMs = 50
			c.Escalation.MinRemainingBudgetMs = 5
			remaining := time.Second
			if !enough {
				remaining = time.Millisecond
			}
			ctx, cancel := context.WithTimeout(context.Background(), remaining)
			defer cancel()
			p := .4
			r := cascade(ctx, c, proposal{arguments: json.RawMessage("{}")}, Result{ValidScores: &Scores{Deny: &p, Category: "safe_and_authorized"}})
			if !r.EscalationTriggered || r.EscalationSent != enough || sent.Load() != enough || r.FailureClass != ReviewerDeadline || r.UsageIncomplete != enough {
				t.Fatal(r)
			}
		})
	}
}

func TestNoFallbackOnPrimaryFailure(t *testing.T) {
	good := routerBody(0, 0, 0, "safe_and_authorized")
	refuse := strings.Replace(good, `"type":"noul","noul":0`, `"type":"refusal","refusal":"PRIVATE"`, 1)
	for _, tc := range []struct {
		name, body string
		want       FailureClass
	}{
		{"refusal", refuse, ReviewerRefusal},
		{"bare refusal", strings.Replace(refuse, `,"refusal":"PRIVATE"`, "", 1), ReviewerRefusal},
		{"numeric refusal", strings.Replace(refuse, `"PRIVATE"`, "123", 1), ReviewerInvalidResponse},
		{"null refusal", strings.Replace(refuse, `"PRIVATE"`, "null", 1), ReviewerRefusal},
		{"blank refusal", strings.Replace(refuse, `"PRIVATE"`, `" "`, 1), ReviewerInvalidResponse},
		{"null refusal payload", strings.Replace(refuse, `"type":"refusal"`, `"type":"refusal","noul":null`, 1), ReviewerRefusal},
		{"conflict", strings.Replace(good, `"noul":0`, `"noul":0,"score":99`, 1), ReviewerInvalidResponse},
		{"case", strings.Replace(good, `"score":0`, `"Score":0`, 1), ReviewerInvalidResponse},
		{"kelvin", strings.Replace(good, "risk_level", `ris\u212A_level`, 1), ReviewerInvalidResponse},
		{"refusal with malformed sibling", strings.Replace(refuse, `"score":0`, `"score":4`, 1), ReviewerInvalidResponse},
		{"overlap", strings.Replace(good, `"type":"noul"`, `"type":"refusal"`, 1), ReviewerInvalidResponse},
		{"wrong predicate", strings.Replace(good, "should_deny_tool_call", "allow_tool_call", 1), ReviewerInvalidResponse},
		{"category", strings.Replace(good, "safe_and_authorized", "PRIVATE", 1), ReviewerInvalidResponse},
		{"nonfinite", strings.Replace(good, `"score":0`, `"score":1e900`, 1), ReviewerInvalidResponse},
		{"negative", strings.Replace(good, `"noul":0`, `"noul":-0.2`, 1), ReviewerInvalidResponse},
		{"invalid cost", strings.Replace(good, "0.002", "-0.01", 1), ""},
		{"duplicate top", strings.Replace(good, `"answers":`, `"answers":{},"answers":`, 1), ReviewerInvalidResponse},
		{"duplicate answer", strings.Replace(good, `"risk_level":`, `"risk_level":{},"risk_level":`, 1), ReviewerInvalidResponse},
		{"redirect", good, ReviewerTransport},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var n atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n.Add(1)
				if tc.name == "redirect" {
					w.Header().Set("Location", "/responses")
					w.WriteHeader(307)
				}
				io.WriteString(w, tc.body)
			}))
			defer srv.Close()
			r := (Plan{Result: Result{Stage: "review"}}).Review(context.Background(), cascadeConfig(srv.URL), policy.Input{})
			if r.FailureClass != tc.want || r.EscalationTriggered || n.Load() != 1 || strings.Contains(r.Reason, "PRIVATE") {
				t.Fatal(r)
			}
			if tc.name == "refusal" && (amount(r.ReportedUSD) != .002 || r.Usage.Input != 12) {
				t.Fatal(r.Accounting)
			}
		})
	}
}

func TestEscalationFailureIsFinal(t *testing.T) {
	good := responseBody(allowed)
	refusal := strings.Replace(good, fmt.Sprintf(`{"type":"output_text","text":%q}`, allowed), `{"type":"refusal","refusal":"PRIVATE"}`, 1)
	for _, tc := range []struct {
		name, body string
		want       FailureClass
		unknown    bool
	}{
		{"invalid", responseBody("{}"), ReviewerInvalidResponse, false},
		{"refusal", refusal, ReviewerRefusal, false},
		{"deny", responseBody(strings.NewReplacer("safe_and_authorized", "prohibited_by_user", `"allow"`, `"deny"`).Replace(allowed)), ReasonCategoryDenied, false},
		{"invalid cost", strings.Replace(good, `"input_tokens":100`, `"input_tokens":100,"cost":-1`, 1), "", true},
		{"oversized", good + strings.Repeat(" ", MaxResponseBytes), ReviewerInvalidResponse, true},
		{"transport", "", ReviewerHTTPStatus, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var n atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				// Drain the POST so closing the connection cannot truncate the oversized reply.
				if _, err := io.Copy(io.Discard, r.Body); err != nil {
					t.Error(err)
					return
				}
				if n.Add(1) == 1 {
					io.WriteString(w, routerBody(.21, 0, 0, "safe_and_authorized"))
					return
				}
				if tc.name == "transport" {
					w.WriteHeader(429)
				}
				io.WriteString(w, tc.body)
			}))
			defer srv.Close()
			r := (Plan{Result: Result{Stage: "review"}}).Review(context.Background(), cascadeConfig(srv.URL), policy.Input{})
			if r.FailureClass != tc.want || r.EscalationFailureClass != tc.want || r.CostUnknown != tc.unknown || !r.EscalationSent || n.Load() != 2 || amount(r.ReportedUSD) != .002 || strings.Contains(r.Reason, "PRIVATE") {
				t.Fatal(r)
			}
		})
	}
}

// Simulate a response body that remains readable after the request deadline.
// Unlike a slow header, this reaches the post-decode check with known billing.
type lateTransport struct{}

func (lateTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Body: io.NopCloser(&lateBody{ctx: req.Context(), data: strings.NewReader(responseBody(allowed))})}, nil
}

type lateBody struct {
	ctx  context.Context
	data *strings.Reader
}

func (b *lateBody) Read(p []byte) (int, error) {
	deadline, _ := b.ctx.Deadline()
	time.Sleep(time.Until(deadline) + time.Millisecond)
	return b.data.Read(p)
}

// The parent reports a deadline but its cancellation signal is delayed.
// WithTimeout inherits the earlier deadline without installing another timer.
type delayedCancellation struct {
	context.Context
	end time.Time
}

func (c delayedCancellation) Deadline() (time.Time, bool) { return c.end, true }

func TestRejectDecodedLateAllow(t *testing.T) {
	transport := client.Transport
	client.Transport = lateTransport{}
	defer func() { client.Transport = transport }()
	c := cascadeConfig("https://example.invalid")
	ctx := delayedCancellation{context.Background(), time.Now().Add(600 * time.Millisecond)}
	prob := .45
	r := cascade(ctx, c, proposal{arguments: json.RawMessage("{}")}, Result{ValidScores: &Scores{Deny: &prob, Category: "safe_and_authorized"}})
	if !r.EscalationSent || r.FailureClass != ReviewerDeadline || r.UsageIncomplete || r.Usage.Input != 100 || amount(r.EstimatedUSD) == 0 || ctx.Err() != nil {
		t.Fatal(r)
	}
}

func TestNoRedirectForwarding(t *testing.T) {
	var forwarded atomic.Int32
	dest := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { forwarded.Add(1) }))
	defer dest.Close()
	for _, code := range []int{301, 302, 303, 307, 308} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, dest.URL, code) }))
			defer first.Close()
			for _, provider := range []string{config.OpenAIDecisions, config.OpenRouterDecisions, config.GoogleDecisions, config.OpenAIResponses} {
				out := send(context.Background(), config.API{Provider: provider, BaseURL: first.URL, APIKey: "private-key"}, proposal{}, time.Time{})
				if out.Failure != ReviewerTransport || forwarded.Load() != 0 {
					t.Fatal(provider, out)
				}
			}
		})
	}
}

func TestRouterAllowFloor(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(raw), `"allow_tool_call":`) || strings.Contains(string(raw), "should_deny_tool_call") {
			t.Error("wrong predicate")
		}
		io.WriteString(w, strings.Replace(routerBody(.91, .07, 1, "safe_and_authorized"), "should_deny_tool_call", "allow_tool_call", 1))
	}))
	defer srv.Close()
	floor := .9
	c := config.Config{API: config.API{Provider: config.OpenRouterDecisions, BaseURL: srv.URL, MinAllowProbability: &floor}}
	r := (Plan{Result: Result{Stage: "review"}}).Review(context.Background(), c, policy.Input{})
	if r.Decision() != "allow" || r.ValidScores.Allow != .91 || r.ValidScores.Violation != .07 || r.ValidScores.Deny != nil {
		t.Fatal(r)
	}
}

func TestDispatchBoundary(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	end, _ := ctx.Deadline()
	latest := end.Add(-500 * time.Millisecond)
	for _, delta := range []time.Duration{-1, 0, 1} {
		if canDispatch(ctx, latest.Add(delta), latest) != (delta <= 0) {
			t.Fatal(delta)
		}
	}
	cancel()
	if canDispatch(ctx, latest, latest) {
		t.Fatal("cancelled dispatch")
	}
}

func TestUsageProtocolPrecedence(t *testing.T) {
	good := fmt.Sprintf(response, 0., 0., 1.)
	refusal := strings.Replace(good, `"type":"score","score":0`, `"type":"refusal"`, 1)
	for _, tc := range []struct {
		body, usage string
		want        FailureClass
	}{
		{good, `{"input_tokens":null}`, ""},
		{good, `{"input_tokens":"1"}`, ""},
		{refusal, `{"input_tokens":"1"}`, ReviewerRefusal},
		{good, `{}`, ""}, {refusal, `{}`, ReviewerRefusal},
	} {
		body := strings.Replace(tc.body, "{", `{"usage":`+tc.usage+",", 1)
		r := legacyVerdict(strings.NewReader(body), .85, Result{})
		if r.FailureClass != tc.want || !r.CostUnknown || !r.UsageIncomplete {
			t.Fatal(tc, r)
		}
	}
}

func TestAmbiguousUsagePreservesVerdict(t *testing.T) {
	for name, usage := range map[string]string{
		"duplicate usage":   `"usage":{},` + responseUsage,
		"aliased usage":     strings.Replace(responseUsage, "usage", "Usage", 1),
		"duplicate counter": strings.Replace(responseUsage, `"input_tokens":`, `"input_tokens":10,"input_tokens":`, 1),
		"aliased counter":   strings.Replace(responseUsage, "input_tokens", "Input_Tokens", 1),
		"aliased detail":    strings.Replace(responseUsage, "cached_tokens", "Cached_tokens", 1),
	} {
		t.Run(name, func(t *testing.T) {
			body := strings.Replace(responseBody(allowed), responseUsage, usage, 1)
			r := verdict(strings.NewReader(body), config.API{Provider: config.OpenAIResponses, Model: "gpt-6.1-terra"}, Result{})
			if r.FailureClass != "" || r.Decision() != "allow" || !r.UsageIncomplete || !r.CostUnknown || r.TotalCostUSD != nil {
				t.Fatal(r)
			}
		})
	}
}

func TestCountersSurviveMalformedCost(t *testing.T) {
	for _, cost := range []string{`"0"`, "-1", "1e400", "{}"} {
		usage := `{"input_tokens":100,"cached_tokens":10,"cache_write_tokens":5,"output_tokens":20,"output_tokens_details":{"reasoning_tokens":7},"cost":` + cost + "}"
		body := strings.Replace(responseBody(allowed), responseUsage, `"usage":`+usage, 1)
		r := verdict(strings.NewReader(body), config.API{Provider: config.OpenAIResponses, Model: "gpt-6.1-terra"}, Result{})
		if r.Decision() != "allow" || r.Usage != (Usage{Input: 100, Cached: 10, Written: 5, Output: 20, Reasoning: 7}) || r.Charges != (Charges{CostUnknown: true}) {
			t.Fatal(cost, r)
		}
	}
	refusal := strings.Replace(fmt.Sprintf(response, 0., 0., 1.), `"type":"score","score":0`, `"type":"refusal"`, 1)
	r := legacyVerdict(strings.NewReader(strings.Replace(refusal, "{", `{"usage":{"input_tokens":1,"cost":"0"},`, 1)), .85, Result{})
	if r.FailureClass != ReviewerRefusal || r.Usage.Input != 1 || r.UsageIncomplete || !r.CostUnknown {
		t.Fatal(r)
	}
}

func TestReportedCostSurvivesMalformedCounter(t *testing.T) {
	for name, usage := range map[string]string{
		"float":         `{"input_tokens":10,"cached_tokens":0.0,"cost":0.01}`,
		"counter first": `{"input_tokens":"bad","cost":0.01}`,
		"cost first":    `{"cost":0.01,"input_tokens":"bad"}`,
	} {
		t.Run(name, func(t *testing.T) {
			body := strings.Replace(fmt.Sprintf(response, 0., 0., 1.), "{", `{"usage":`+usage+",", 1)
			r := legacyVerdict(strings.NewReader(body), .85, Result{})
			if r.FailureClass != "" || !r.UsageIncomplete || !r.CostUnknown ||
				r.TotalCostUSD != nil || amount(r.ReportedUSD) != .01 || r.KnownUSD() != .01 {
				t.Fatal(r)
			}
		})
	}
}

func TestZeroSubtotalsSurvivePartialFailure(t *testing.T) {
	a := price(config.API{Model: "gpt-6-luna"}, json.RawMessage(`{"input_tokens":0}`))
	b := price(config.API{Provider: config.OpenRouterDecisions}, json.RawMessage(`{"input_tokens":1,"cost":0}`))
	a.Add(b)
	a.Add(unknownUsage)
	raw, _ := json.Marshal(a)
	if !strings.Contains(string(raw), `"reported_cost_usd":0`) || !strings.Contains(string(raw), `"estimated_cost_usd":0`) || a.TotalCostUSD != nil || !a.CostUnknown {
		t.Fatal(string(raw))
	}
}

func TestNullableRouterFields(t *testing.T) {
	api := cascadeConfig("").API
	good := routerBody(.1, 0, 0, "safe_and_authorized")
	for _, tc := range []struct {
		fields string
		want   FailureClass
	}{
		{`"score":null,"choice":null,"refusal":null,"probability":null`, ""},
		{`"score":0`, ReviewerInvalidResponse},
		{`"probability":0.75`, ""},
		{`"noul":null`, ReviewerInvalidResponse},
	} {
		body := strings.Replace(good, `"type":"noul"`, `"type":"noul",`+tc.fields, 1)
		if r := verdict(strings.NewReader(body), api, Result{}); r.FailureClass != tc.want {
			t.Error(tc, r)
		}
	}
}

// The entire body is available before the deadline. Cleanup after EOF
// crosses the deadline but cannot invalidate a completed response.
type delayedClose struct {
	io.Reader
	ctx context.Context
}

func (b delayedClose) Close() error { <-b.ctx.Done(); return nil }

type timelyTransport struct{}

func (timelyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Body: delayedClose{strings.NewReader(responseBody(allowed)), req.Context()}}, nil
}
func TestTimelyBodySurvivesDeadline(t *testing.T) {
	old := client.Transport
	client.Transport = timelyTransport{}
	defer func() { client.Transport = old }()
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	r := review(ctx, config.Config{API: config.API{Provider: config.OpenAIResponses, BaseURL: "https://example.invalid"}}, proposal{}, Result{})
	if ctx.Err() == nil || r.Decision() != "allow" || r.Usage.Input != 100 {
		t.Fatal(r)
	}
	if out := send(ctx, config.API{}, proposal{}, time.Time{}); out.Sent || out.Failure != ReviewerDeadline {
		t.Fatal(out)
	}
}

func TestReviewerTransport(t *testing.T) {
	tr := client.Transport.(*http.Transport)
	defaults := http.DefaultTransport.(*http.Transport)
	if tr == defaults || tr.Proxy == nil || tr.DialContext == nil || tr.TLSHandshakeTimeout != defaults.TLSHandshakeTimeout || !tr.ForceAttemptHTTP2 || tr.MaxIdleConnsPerHost != 8 || tr.IdleConnTimeout != 90*time.Second {
		t.Fatal("missing transport defaults or reviewer settings")
	}
}

func TestNullUsageAndCost(t *testing.T) {
	a := price(config.API{Provider: config.OpenAIResponses, Model: "gpt-6.1-terra"}, []byte(`{"input_tokens":10,"output_tokens":3,"cached_tokens":null,"input_tokens_details":{"cached_tokens":2},"output_tokens_details":{"reasoning_tokens":null},"cost":null}`))
	if a.UsageIncomplete || a.CostUnknown || a.EstimatedUSD == nil || a.ReportedUSD != nil || a.Usage != (Usage{Input: 10, Cached: 2, Output: 3}) {
		t.Fatal(a)
	}
}

func TestResponsesStatelessReplay(t *testing.T) {
	i := inspectFixture(t)
	p := proposal{inspection: i, arguments: json.RawMessage("{}")}
	api := config.API{Provider: config.OpenAIResponses, Model: "gpt-4o"}
	adapter := openaiResponses{}
	_, raw := adapter.request(api, p)
	body := raw.(map[string]any)
	if body["reasoning"] != nil || body["include"] != nil || body["store"] != false {
		t.Fatal("unexpected reasoning or storage")
	}
	api.ReasoningEffort = "low"
	_, raw = adapter.request(api, p)
	body = raw.(map[string]any)
	if body["reasoning"] == nil || body["include"] == nil {
		t.Fatal("missing reasoning options")
	}
	const commentary = `{"type":"message","phase":"commentary","role":"assistant","id":"private","status":null,"content":[{"type":"output_text","text":"checking","annotations":["private"]}]}`
	const output = `{"status":"completed","output":[
 {"type":"reasoning","status":null,"encrypted_content":null,"summary":[{"type":"summary_text","text":"private"}]},
 {"type":"reasoning","id":"private","encrypted_content":"cipher","content":[{"type":"reasoning_text","text":"private"}]},
 ` + commentary + `,
 {"type":"function_call","id":"private","status":null,"name":"list_dir","call_id":"a","arguments":"{\"path\":\".\"}"},
 {"type":"function_call","name":"list_dir","call_id":"b","arguments":"{\"path\":\".\"}"}]}`
	if out := adapter.decode(api, p, []byte(output)); out.Failure != "" || len(i.calls) != 2 || len(i.output) != 4 {
		t.Fatal(out)
	}
	replay, err := json.Marshal(i.output)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"private", `"status"`, `"id"`, "annotations"} {
		if strings.Contains(string(replay), key) {
			t.Fatal(string(replay))
		}
	}
	for _, key := range []string{"cipher", `"phase":"commentary"`, `"text":"checking"`, `"call_id":"a"`, `"name":"list_dir"`, `"arguments"`} {
		if !strings.Contains(string(replay), key) {
			t.Fatal(string(replay))
		}
	}
	final := fmt.Sprintf(`{"status":"completed","output":[%s,{"type":"message","role":"assistant","phase":"final_answer","content":[{"type":"output_text","text":%q},{"type":"output_text","text":%q}]}],%s}`, commentary, allowed[:10], allowed[10:], responseUsage)
	if r := verdict(strings.NewReader(final), api, Result{}); r.Decision() != "allow" {
		t.Fatal(r)
	}
	for _, bad := range []string{
		strings.Replace(final, `"phase":`, `"phase":null,"phase":`, 1),
		strings.Replace(final, "commentary", "unknown", 1),
		strings.Replace(final, "null", `"failed"`, 1),
		strings.Replace(final, "null", `"in_progress"`, 1),
	} {
		if r := verdict(strings.NewReader(bad), api, Result{}); r.FailureClass != ReviewerInvalidResponse {
			t.Fatal(r)
		}
	}
}
