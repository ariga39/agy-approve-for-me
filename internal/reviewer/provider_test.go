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
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ariga39/agy-approve-for-me/internal/config"
	"github.com/ariga39/agy-approve-for-me/internal/policy"
)

const allowed = `{"evidence":[{"source":"human","quote_or_fact":"PRIVATE"}],"rationale":"PRIVATE","risk_level":"low","reason_category":"safe_and_authorized","decision":"allow"}`
const responseUsage = `"usage":{"input_tokens":100,"output_tokens":20,"input_tokens_details":{"cached_tokens":10,"cache_write_tokens":5},"output_tokens_details":{"reasoning_tokens":4}}`

func responseBody(text string) string {
	return fmt.Sprintf(`{"status":"completed","output":[{"type":"reasoning"},{"type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":%q}]}],%s}`, text, responseUsage)
}
func routerBody(p, v, risk float64, category string) string {
	return fmt.Sprintf(`{"usage":{"input_tokens":12,"output_tokens":0,"cost":0.002},"answers":{"should_deny_tool_call":{"type":"noul","noul":%g},"violates_user_restriction":{"type":"noul","noul":%g},"risk_level":{"type":"score","score":%g,"probabilities":{}},"reason_category":{"type":"choice","choice":%q}}}`, p, v, risk, category)
}
func cascadeConfig(url string) config.Config {
	cap := .35
	return config.Config{API: config.API{Provider: config.OpenRouterDecisions, Mode: config.DenyCeiling, BaseURL: url + "/alpha", APIKey: "primary", Model: "test/model", MaxDenyProbability: &cap, TimeoutMs: 10000},
		Escalation: &config.Escalation{Enabled: true, Provider: config.OpenAIResponses, Model: "gpt-6.1-terra", BaseURL: url + "/v1", APIKey: "secondary", Above: .2, Below: .85, MinRemainingBudgetMs: 50, TimeoutMs: 2000, MaxOutputTokens: 512, ReasoningEffort: "low"}}
}
func TestCascadeWire(t *testing.T) {
	var calls atomic.Int32
	var state string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var b struct {
			Model, Input, State string
			Tools               []string
			Store               *bool
			Max                 int `json:"max_output_tokens"`
			Reasoning           struct{ Effort string }
			Questions           map[string]struct {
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
		if strings.Contains(string(raw), "prompt_cache_key") || strings.Contains(string(raw), "OMITTED") {
			t.Error("unexpected proposal data")
		}
		switch calls.Add(1) {
		case 1:
			if req.URL.Path != "/alpha/decisions" || req.Header.Get("Authorization") != "Bearer primary" || len(b.Questions) != 4 || b.Input != "" {
				t.Error("wrong Decisions request")
			}
			if !strings.HasPrefix(b.State, denialRubric) || !strings.Contains(b.State, `"verifiedFacts":`) || !strings.Contains(b.State, `"role":"proposed_function_call","name":"write_file","arguments":{`) || !strings.Contains(b.State, `"contentOmitted":true`) {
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
			if req.URL.Path != "/v1/responses" || req.Header.Get("Authorization") != "Bearer secondary" || b.Input != state || b.Store == nil || *b.Store || b.Tools == nil || len(b.Tools) > 0 || b.Max != 512 || b.Reasoning.Effort != "low" || !f.Strict || f.Type != "json_schema" || len(f.Schema.Required) != 5 || f.Schema.Additional == nil || *f.Schema.Additional {
				t.Error("wrong Responses request")
			}
			io.WriteString(w, responseBody(allowed))
		default:
			t.Error("unexpected request")
		}
	}))
	defer srv.Close()
	c := cascadeConfig(srv.URL)
	p := Plan{Result: Result{Stage: "review", ToolFamily: WriteFile}}
	p.assessment.Grant = policy.SessionScratch
	r := p.Review(context.Background(), c, policy.Input{ToolCall: policy.Call{Name: "write_file", Args: map[string]json.RawMessage{"Path": json.RawMessage(`"note"`), "Content": json.RawMessage(`"OMITTED"`)}}})
	data, _ := json.Marshal(r)
	if r.Decision() != "allow" || calls.Load() != 2 || !r.EscalationSent || r.DecisionSource != "escalation" || r.Usage.Input != 112 || r.Usage.Output != 20 || r.ReportedUSD != .002 || r.EstimatedUSD != .00019175 || strings.Contains(string(data), "PRIVATE") {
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
			if tc.name == "risk check" {
				risk := 1.5
				c.Escalation.RiskAtLeast = &risk
			}
			s := Scores{Deny: &tc.p, Allow: 1 - tc.p, Violation: tc.v, Risk: tc.risk, Category: tc.cat}
			r := cascade(context.Background(), c, proposal{arguments: json.RawMessage("{}")}, Result{ValidScores: &s})
			if r.FailureClass != tc.want || r.EscalationTriggered != tc.trigger || r.EscalationSent != tc.trigger || (calls.Load() == 1) != tc.trigger {
				t.Fatal(r)
			}
		})
	}
}

func TestVerdictContract(t *testing.T) {
	valid := responseBody(allowed)
	refusal := strings.Replace(valid, fmt.Sprintf(`{"type":"output_text","text":%q}`, allowed), `{"type":"refusal","refusal":"PRIVATE"}`, 1)
	for _, tc := range []struct {
		name, body string
		want       FailureClass
	}{
		{"valid", valid, ""}, {"refusal", refusal, ReviewerRefusal},
		{"mixed", strings.Replace(valid, `"content":[`, `"content":[{"type":"refusal","refusal":"PRIVATE"},`, 1), ReviewerInvalidResponse},
		{"wrong status", strings.Replace(valid, "completed", "incomplete", 1), ReviewerInvalidResponse},
		{"wrong role", strings.Replace(valid, "assistant", "user", 1), ReviewerInvalidResponse},
		{"tool", strings.Replace(valid, "reasoning", "function_call", 1), ReviewerInvalidResponse},
		{"duplicate", responseBody(strings.Replace(allowed, `"decision":`, `"decision":"deny","decision":`, 1)), ReviewerInvalidResponse},
		{"contradiction", responseBody(strings.Replace(allowed, "safe_and_authorized", "prohibited_by_user", 1)), ReviewerInvalidResponse},
		{"critical", responseBody(strings.Replace(allowed, "low", "critical", 1)), ReviewerInvalidResponse},
		{"unsafe deny", responseBody(strings.Replace(strings.Replace(allowed, "safe_and_authorized", "prohibited_by_user", 1), `"allow"`, `"deny"`, 1)), ""},
		{"safe deny", responseBody(strings.Replace(allowed, `"allow"`, `"deny"`, 1)), ReviewerInvalidResponse},
		{"missing evidence", responseBody(strings.Replace(allowed, "evidence", "other", 1)), ReviewerInvalidResponse},
		{"empty source", responseBody(strings.Replace(allowed, "human", " ", 1)), ReviewerInvalidResponse},
		{"extra", responseBody(strings.Replace(allowed, `"source"`, `"extra":0,"source"`, 1)), ReviewerInvalidResponse},
		{"trailing", responseBody(allowed + "{}"), ReviewerInvalidResponse},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := openaiResponses{}.decode(config.API{}, []byte(tc.body))
			data, _ := json.Marshal(out)
			if out.Failure != tc.want || strings.Contains(string(data), "PRIVATE") {
				t.Fatal(string(data))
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
		incomplete, unknown, invalid bool
		cost                         float64
	}{
		{"zero", config.OpenRouterDecisions, "custom", `{"input_tokens":0,"cost":0}`, false, false, false, 0},
		{"omitted", config.OpenRouterDecisions, "gpt-6-luna", `{"input_tokens":10}`, false, true, false, 0},
		{"unverified", config.OpenAIDecisions, "gpt-6-luna-unknown", `{"input_tokens":10}`, false, true, false, 0},
		{"luna", config.OpenAIDecisions, "gpt-6-luna", `{"input_tokens":3000,"cached_tokens":2000,"cache_write_tokens":500}`, false, false, false, .0001325},
		{"terra", config.OpenAIResponses, "gpt-6.1-terra", `{"input_tokens":100,"output_tokens":20,"output_tokens_details":{"reasoning_tokens":10}}`, false, false, false, .0002},
		{"missing output", config.OpenAIResponses, "gpt-6.1-terra", `{"input_tokens":10}`, true, true, false, 0},
		{"reported partial", config.OpenRouterDecisions, "m", `{"cost":0.01}`, true, true, false, .01},
		{"invalid cache", config.OpenRouterDecisions, "m", `{"input_tokens":5,"cached_tokens":3,"cache_write_tokens":3}`, true, true, false, 0},
		{"invalid reasoning", config.OpenAIResponses, "m", `{"input_tokens":10,"output_tokens":3,"output_tokens_details":{"reasoning_tokens":4}}`, true, true, false, 0},
		{"negative", config.OpenRouterDecisions, "m", `{"input_tokens":1,"cost":-1}`, true, true, true, 0},
		{"null", config.OpenRouterDecisions, "m", `{"input_tokens":1,"cost":null}`, true, true, true, 0},
		{"overflow", config.OpenRouterDecisions, "m", `{"input_tokens":1,"cost":1e400}`, true, true, true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, ok := price(config.API{Provider: tc.provider, Model: tc.model}, json.RawMessage(tc.usage))
			if ok == tc.invalid || a.CostUnknown != tc.unknown || a.UsageIncomplete != tc.incomplete || (a.TotalCostUSD == nil) != tc.unknown || a.KnownUSD() != tc.cost {
				t.Fatal(a, ok)
			}
		})
	}
	a := Accounting{Usage: Usage{Input: math.MaxInt64}}
	a.Add(Accounting{Usage: Usage{Input: 1}, Charges: Charges{ReportedUSD: .25}})
	if a.TotalCostUSD != nil || !a.UsageIncomplete || a.ReportedUSD != .25 {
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
		{"truncated", good, ReviewerTransport},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.name == "truncated" {
					w.Header().Set("Content-Length", "10000")
				}
				io.WriteString(w, tc.body)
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
		{"refusal with malformed sibling", strings.Replace(refuse, `"score":0`, `"score":4`, 1), ReviewerInvalidResponse},
		{"overlap", strings.Replace(good, `"type":"noul"`, `"type":"refusal"`, 1), ReviewerInvalidResponse},
		{"wrong predicate", strings.Replace(good, "should_deny_tool_call", "allow_tool_call", 1), ReviewerInvalidResponse},
		{"category", strings.Replace(good, "safe_and_authorized", "PRIVATE", 1), ReviewerInvalidResponse},
		{"nonfinite", strings.Replace(good, `"score":0`, `"score":1e900`, 1), ReviewerInvalidResponse},
		{"negative", strings.Replace(good, `"noul":0`, `"noul":-0.2`, 1), ReviewerInvalidResponse},
		{"invalid cost", strings.Replace(good, "0.002", "-0.01", 1), ReviewerInvalidResponse},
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
			if r.Decision() != "deny" || r.FailureClass != tc.want || r.EscalationTriggered || n.Load() != 1 || strings.Contains(r.Reason, "PRIVATE") {
				t.Fatal(r)
			}
			if tc.name == "refusal" && (r.ReportedUSD != .002 || r.Usage.Input != 12) {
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
		{"invalid cost", strings.Replace(good, `"input_tokens":100`, `"input_tokens":100,"cost":-1`, 1), ReviewerInvalidResponse, true},
		{"oversized", good + strings.Repeat(" ", MaxResponseBytes), ReviewerInvalidResponse, true},
		{"transport", "", ReviewerHTTPStatus, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var n atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
			if r.Decision() != "deny" || r.FailureClass != tc.want || r.EscalationFailureClass != tc.want || r.CostUnknown != tc.unknown || !r.EscalationSent || n.Load() != 2 || r.ReportedUSD != .002 || strings.Contains(r.Reason, "PRIVATE") {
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
	<-b.ctx.Done()
	return b.data.Read(p)
}
func TestRejectDecodedLateAllow(t *testing.T) {
	transport := client.Transport
	client.Transport = lateTransport{}
	defer func() { client.Transport = transport }()
	c := cascadeConfig("https://example.invalid")
	c.Escalation.TimeoutMs = 40
	c.Escalation.MinRemainingBudgetMs = 40
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	prob := .45
	r := cascade(ctx, c, proposal{arguments: json.RawMessage("{}")}, Result{ValidScores: &Scores{Deny: &prob, Category: "safe_and_authorized"}})
	if !r.EscalationSent || r.FailureClass != ReviewerDeadline || r.UsageIncomplete || r.Usage.Input != 100 || r.EstimatedUSD == 0 || ctx.Err() != nil {
		t.Fatal(r)
	}
}

func TestStandaloneVerdictBindsLiteralTarget(t *testing.T) {
	home := t.TempDir()
	for _, file := range []string{"a", "b"} {
		if err := os.WriteFile(home+"/"+file, nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	c := config.Config{API: config.API{Provider: config.OpenAIResponses, Mode: config.Verdict}}
	in := policy.Input{HookEventName: "PreToolUse", Cwd: home, WorkspacePaths: []string{home}, ToolCall: policy.Call{Name: "run_command", Args: map[string]json.RawMessage{"CommandLine": json.RawMessage(`"cat note"`)}}}
	target := func(dest string) Plan {
		if err := os.Symlink(dest, home+"/note"); err != nil {
			t.Fatal(err)
		}
		return Prepare(home, home+"/gate", c, in)
	}
	a := target("a")
	if err := os.Remove(home + "/note"); err != nil {
		t.Fatal(err)
	}
	b := target("b")
	if a.SameTarget(b) || a.Result.PolicyVersion != "v3" || a.Result.PromptVersion != "v3" {
		t.Fatal("standalone verdict lost v3 target binding")
	}
}
