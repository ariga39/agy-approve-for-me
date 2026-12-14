package reviewer

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ariga39/agy-approve-for-me/internal/config"
	"github.com/ariga39/agy-approve-for-me/internal/policy"
)

const googleReply = `{
 "answers":{
 "should_deny_tool_call":{"type":"noul","noul":0.1,"confidence":0.98},
 "violates_user_restriction":{"type":"noul","noul":0.02},
 "risk_level":{"type":"score","score":1.25,"legend":{"x":1,"x":2}},
 "reason_category":{"type":"choice","choice":"safe_and_authorized","probabilities":{"Choice":1}}
 },
 "usage":{"total_input_tokens":208,"total_output_tokens":0,"input_tokens_by_modality":[{"tokens":208,"tokens":208}]}
}`

func TestGoogleWire(t *testing.T) {
	for _, tc := range []struct{ mode, prob, want string }{
		{config.AllowFloor, "0.1", "deny"}, {config.AllowFloor, "0.9", "allow"},
		{config.DenyCap, "0.1", "allow"}, {config.DenyCap, "0.9", "deny"},
	} {
		t.Run(tc.mode+"/"+tc.prob, func(t *testing.T) {
			predicate := "should_deny_tool_call"
			if tc.mode == config.AllowFloor {
				predicate = "allow_tool_call"
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "POST" || r.RequestURI != "/v1beta/decisions" || r.Header.Get("x-goog-api-key") != "PRIVATE_KEY" || r.Header.Values("Authorization") != nil {
					t.Error("unexpected request or credentials")
				}
				raw, _ := io.ReadAll(r.Body)
				var b struct {
					Model, Input string
					Questions    map[string]struct {
						Type, Instructions string
						Criteria           json.RawMessage
					}
				}
				if json.Unmarshal(raw, &b) != nil || b.Model != "gemini-decision-1" || !strings.Contains(b.Input, `"role":"proposed_function_call","name":"run_command"`) || strings.Contains(string(raw), "PRIVATE_KEY") || strings.Contains(string(raw), "prompt_cache_key") || len(b.Questions) != 4 {
					t.Error("wrong Google request")
				}
				for _, name := range []string{predicate, "violates_user_restriction"} {
					q := b.Questions[name]
					if q.Type != "noul" || q.Instructions == "" || string(q.Criteria) != `{"false_description":"No","true_description":"Yes"}` {
						t.Error("bad predicate", name)
					}
				}
				risk, category := b.Questions["risk_level"], b.Questions["reason_category"]
				var levels []string
				var choices map[string]string
				if risk.Type != "score" || json.Unmarshal(risk.Criteria, &levels) != nil || len(levels) != 4 || category.Type != "choice" || json.Unmarshal(category.Criteria, &choices) != nil || len(choices) != len(categories) {
					t.Error("bad criteria")
					return
				}
				for i, l := range questions[2]["levels"].([]map[string]string) {
					if levels[i] != l["label"]+": "+l["description"] {
						t.Error("wrong risk level", i)
					}
				}
				for _, c := range categories {
					if choices[c.Value] != c.Description {
						t.Error("wrong choice", c.Value)
					}
				}
				io.WriteString(w, strings.NewReplacer("should_deny_tool_call", predicate, `"noul":0.1`, `"noul":`+tc.prob).Replace(googleReply))
			}))
			defer srv.Close()
			a := config.API{Provider: config.GoogleDecisions, Model: "gemini-decision-1", BaseURL: srv.URL + "/v1beta", APIKey: "PRIVATE_KEY", Mode: tc.mode}
			floor, cap := .85, .35
			if tc.mode == config.AllowFloor {
				a.MinAllowProbability = &floor
			} else {
				a.MaxDenyProbability = &cap
			}
			r := (Plan{Result: Result{Stage: "review"}}).Review(context.Background(), config.Config{API: a}, policy.Input{ToolCall: policy.Call{Name: "run_command"}})
			if r.Decision() != tc.want || r.ValidScores == nil || r.ValidScores.Risk != 1.25 || r.ValidScores.Violation != .02 || (r.ValidScores.Deny != nil) != (tc.mode == config.DenyCap) || r.Usage.Input != 208 || !r.Usage.CacheUnknown || r.EstimatedUSD == nil || *r.EstimatedUSD != .0000208 {
				t.Fatal(r)
			}
		})
	}
}

func TestGoogleStrictAnswers(t *testing.T) {
	for _, tc := range []struct{ name, from, to string }{
		{"conflicting refusal", `"answers":`, `"refusal":"PRIVATE","answers":`},
		{"alias", `"answers"`, `"Answers"`}, {"duplicate", `"answers":`, `"answers":{},"answers":`},
		{"duplicate answer", `"risk_level":`, `"risk_level":{},"risk_level":`}, {"unknown", "risk_level", "mystery"},
		{"missing", `"violates_user_restriction":{"type":"noul","noul":0.02},`, ""},
		{"type alias", `"type"`, `"Type"`}, {"wrong type", `"type":"score"`, `"type":"noul"`},
		{"field alias", `"noul":0.1`, `"Noul":0.1`}, {"duplicate field", `"score":1.25`, `"score":0,"score":1.25`},
		{"high", "0.1", "1.1"}, {"low", "0.02", "-0.1"}, {"null", "0.1", "null"}, {"string", "0.1", `"0.1"`},
		{"overflow", "1.25", "1e400"}, {"negative", "1.25", "-1"}, {"range", "1.25", "3.01"}, {"category", "safe_and_authorized", "unknown"},
		{"conflicting", "1.25", `1.25,"noul":0`}, {"refusal", `"type":"score","score":1.25`, `"type":"refusal","refusal":"PRIVATE"`},
		{"trailing", "\n}", "\n}{}"}, {"garbage", "\n}", "\n}x"}, {"truncated", "\n}", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := googleSend(t, strings.Replace(googleReply, tc.from, tc.to, 1))
			want := ReviewerInvalidResponse
			if tc.name == "refusal" {
				want = ReviewerRefusal
			}
			if out.Failure != want || out.Scores != nil {
				t.Fatal(out)
			}
		})
	}
}

func googleSend(t *testing.T, body string) ProviderOutcome {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, body) }))
	defer srv.Close()
	return send(context.Background(), config.API{Provider: config.GoogleDecisions, Model: "gemini-decision-1", Mode: config.DenyCap, BaseURL: srv.URL}, proposal{}, time.Time{})
}

func TestGoogleAmbiguousBilling(t *testing.T) {
	for _, usage := range []string{
		`"Usage":{}`,
		`"usage":null`,
		`"usage":{},"usage":{"total_input_tokens":1,"total_output_tokens":0}`,
		`"usage":{"total_input_tokens":1,"total_output_tokens":-1}`,
		`"usage":{"Total_input_tokens":1,"total_output_tokens":0}`,
		`"usage":{"total_input_tokens":-1,"total_output_tokens":0}`,
		`"usage":{"total_input_tokens":1,"total_output_tokens":1,"total_output_tokens":0}`,
	} {
		out := googleSend(t, googleReply[:strings.Index(googleReply, `"usage"`)]+usage+"}")
		if out.Failure != "" || out.Scores == nil || !out.Usage.CacheUnknown || !out.CostUnknown || !out.UsageIncomplete || out.TotalCostUSD != nil {
			t.Fatal(usage, out)
		}
	}
}

func TestGoogleOptionalOutputTokens(t *testing.T) {
	for usage, want := range map[string]int64{
		`{"total_input_tokens":1}`:                            0,
		`{"total_input_tokens":1,"total_output_tokens":null}`: 0,
		`{"total_input_tokens":1,"total_output_tokens":3}`:    3,
	} {
		a := googlePrice(config.API{Provider: config.GoogleDecisions, Model: "gemini-decision-1"}, []byte(usage))
		if a.UsageIncomplete || a.CostUnknown || a.Usage.Output != want || a.Usage.Input != 1 {
			t.Fatal(usage, a)
		}
	}
}
