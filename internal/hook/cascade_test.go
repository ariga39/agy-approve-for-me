package hook

import (
	"encoding/json"
	"fmt"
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
	"github.com/ariga39/agy-approve-for-me/internal/reviewer"
	"github.com/ariga39/agy-approve-for-me/internal/testhost"
	"github.com/ariga39/agy-approve-for-me/internal/transcript"
)

func TestEscalatedFreshness(t *testing.T) {
	for _, tc := range []struct {
		name          string
		calls         int32
		source, route string
		failure       reviewer.FailureClass
	}{
		{"late postcheck", 2, "escalation", "cascade", ""},
		{"google", 2, "escalation", "cascade", ""},
		{"unchanged", 2, "escalation", "cascade", ""},
		{"fast first", 3, "escalation", "cascade", ""},
		{"retry exhausted", 2, "local", "cascade", reviewer.AuthorizationChanged},
		{"transcript", 4, "escalation", "cascade", ""},
		{"rule", 4, "escalation", "cascade", ""},
		{"sandbox", 4, "escalation", "cascade", ""},
		{"switch provider", 3, "primary", "single", ""},
		{"fast on retry", 3, "primary", "cascade", ""},
		{"protected", 2, "local", "cascade", reviewer.AuthorizationChanged},
		{"second drift", 4, "local", "cascade", reviewer.AuthorizationChanged},
		{"target", 2, "local", "cascade", reviewer.AuthorizationChanged},
		{"invalid config", 2, "local", "cascade", reviewer.InvalidConfig},
		{"malformed last", 4, "escalation", "cascade", ""},
		{"unknown first", 4, "escalation", "cascade", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := testhost.Home(t)
			write := func(path, text string) {
				t.Helper()
				if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(text), 0600); err != nil {
					t.Fatal(err)
				}
			}
			const id = "11111111-1111-1111-1111-111111111111"
			log := transcript.Log(home+"/.gemini/antigravity-cli/brain", id)
			const turn = `{"source":"USER_EXPLICIT","type":"USER_INPUT","content":"<USER_REQUEST>Read note</USER_REQUEST>"}`
			write(log, turn+"\n")
			write(home+"/rule", "Permit inspection.")
			write(home+"/a", "a")
			write(home+"/b", "b")
			if err := os.Symlink("a", home+"/note"); err != nil {
				t.Fatal(err)
			}
			in := policy.Input{HookEventName: "PreToolUse", Cwd: home, WorkspacePaths: []string{home}, Session: transcript.Session{ConversationID: id, TranscriptPath: log}, ToolCall: policy.Call{Name: "run_command", Args: map[string]json.RawMessage{"CommandLine": json.RawMessage(`"cat note"`)}}}
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n := calls.Add(1)
				if r.URL.Path == "/responses" {
					if tc.name == "google" && (r.Header.Get("Authorization") != "Bearer private-secondary" || r.Header.Get("x-goog-api-key") != "") {
						t.Error("wrong secondary credentials")
					}
					const doc = `{"decision":"allow","risk_level":"low","reason_category":"safe_and_authorized","evidence":[{"source":"user","fact":"PRIVATE"}],"rationale":"PRIVATE"}`
					fmt.Fprintf(w, `{"status":"completed","error":null,"incomplete_details":null,"output":[{"type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":%q}]}],"usage":{"input_tokens":100,"output_tokens":10}}`, doc)
					return
				}
				prob := .4
				if n == 1 && tc.name == "fast first" || n == 3 && tc.name == "fast on retry" {
					prob = .01
				}
				charge := `,"cost":0.001`
				if tc.name == "malformed last" && n == 3 {
					charge = `,"cost":null`
				}
				if tc.name == "unknown first" && n == 1 {
					charge = ""
				}
				usage := fmt.Sprintf(`{"input_tokens":20,"cached_tokens":5,"cache_write_tokens":3%s}`, charge)
				if tc.name == "google" {
					if r.Header.Get("x-goog-api-key") != "private-key" || r.Header.Get("Authorization") != "" {
						t.Error("wrong Google credentials")
					}
					usage = `{"total_input_tokens":20,"total_output_tokens":0}`
				}
				fmt.Fprintf(w, `{"usage":%s,"answers":{"should_deny_tool_call":{"type":"noul","noul":%g},"violates_user_restriction":{"type":"noul","noul":0},"risk_level":{"type":"score","score":0},"reason_category":{"type":"choice","choice":"safe_and_authorized"}}}`, usage, prob)
			}))
			defer srv.Close()
			path := filepath.Join(home, config.Dir, "config.json")
			cfg := fmt.Sprintf(`{"api":{"provider":"openrouter-decisions","baseUrl":%q,"model":"primary-model","apiKey":"private-key","timeoutMs":6000,"maxDenyProbability":0.35},"escalation":{"enabled":true,"provider":"openai-responses","model":"gpt-6.1-terra","apiKey":"private-secondary","baseUrl":%q,"timeoutMs":3000,"minRemainingBudgetMs":500,"escalateAboveDenyProbability":0.05,"escalateBelowDenyProbability":0.85},"policy":{"trustedRuleFiles":["~/rule"],"maxUserHistoryBytes":4096},"audit":{"enabled":true,"path":"~/audit"}}`, srv.URL, srv.URL)
			if tc.name == "google" {
				cfg = strings.NewReplacer("openrouter-decisions", "google-decisions", "primary-model", "gemini-decision-1").Replace(cfg)
			}
			write(path, cfg)
			loads := 0
			start := time.Now()
			load := func(dir string) (config.Config, error) {
				loads++
				if loads == 2 || tc.name == "second drift" && loads == 3 {
					switch tc.name {
					case "fast first", "retry exhausted", "transcript", "second drift", "fast on retry", "unknown first", "malformed last":
						write(log, strings.Repeat(turn+"\n", loads))
					case "rule":
						write(home+"/rule", "Inspect only.")
					case "sandbox":
						write(home+"/.gemini/antigravity-cli/settings.json", `{"enableTerminalSandbox":true}`)
					case "switch provider":
						write(path, `{"api":{"provider":"openai-responses","model":"gpt-6.1-terra","apiKey":"third-key","baseUrl":"`+srv.URL+`","timeoutMs":6000},`+cfg[strings.Index(cfg, `"policy":`):])
					case "invalid config":
						write(path, "{}")
					case "protected":
						write(path, strings.Replace(cfg, `"policy":{`, `"policy":{"protectedPaths":["~/note"],`, 1))
					case "target":
						if err := os.Remove(home + "/note"); err != nil {
							t.Fatal(err)
						}
						if err := os.Symlink("b", home+"/note"); err != nil {
							t.Fatal(err)
						}
					}
				}
				c, err := config.Load(dir)
				if tc.name == "late postcheck" {
					// Leave room for cold parser initialization and both requests
					// under -race, then cross the API deadline during revalidation.
					const timeout = 3 * time.Second
					c.API.TimeoutMs = timeout.Milliseconds()
					if loads == 2 {
						time.Sleep(time.Until(start.Add(timeout)))
					}
				}
				return c, err
			}
			var opts Options
			if tc.name == "retry exhausted" {
				opts.MinimumRetryTime = Budget
			}
			r := opts.Evaluate(start, start.Add(Budget), home, in, load)
			if r.FailureClass != tc.failure || r.EffectiveRoute != tc.route || r.DecisionSource != tc.source || calls.Load() != tc.calls || !r.EscalationTriggered || !r.EscalationSent || r.EscalationProvider != config.OpenAIResponses {
				t.Fatal(r, calls.Load())
			}
			l2 := int64(1)
			if tc.calls == 4 || tc.name == "switch provider" {
				l2 = 2
			}
			l1 := int64(tc.calls) - l2
			sends := int(l2)
			if tc.name == "switch provider" {
				sends--
			}
			if !r.PrimarySent || r.EscalationSendCount != sends || r.PrimaryLatencyMS < 0 || r.EscalationLatencyMS < 0 || r.AuditFailed {
				t.Fatal(r.Diagnostics)
			}
			if tc.name == "google" {
				if r.Decision() != "allow" || r.PrimaryProvider != config.GoogleDecisions || !r.Usage.CacheUnknown || r.Usage.Input != 120 || r.Usage.Output != 10 || r.TotalCostUSD == nil || math.Abs(*r.TotalCostUSD-.000152) > 1e-12 || r.ReportedUSD != nil {
					t.Fatal(r.Accounting)
				}
			} else {
				if !r.Usage.Valid() || r.Usage.Cached != 5*l1 || r.Usage.Written != 3*l1 || r.Usage.Input != 20*l1+100*l2 || r.Usage.Output != 10*l2 || r.EstimatedUSD == nil || *r.EstimatedUSD != float64(l2)*.00015 {
					t.Fatal(r.Accounting)
				}
				if r.UsageIncomplete {
					t.Fatal(r.Usage)
				}
				if tc.name == "unknown first" || tc.name == "malformed last" {
					l1--
					if !r.CostUnknown || r.TotalCostUSD != nil {
						t.Fatal(r.Accounting)
					}
				} else if r.CostUnknown || r.TotalCostUSD == nil || *r.TotalCostUSD != r.KnownUSD() {
					t.Fatal(r.Accounting)
				}
				if r.ReportedUSD == nil || *r.ReportedUSD != float64(l1)*.001 {
					t.Fatal(r.Accounting)
				}
			}
			data, err := os.ReadFile(home + "/audit")
			prompt := "v3+responses"
			if tc.route == "single" {
				prompt = "v3-responses"
			}
			if r.PolicyVersion != "v3" || r.PromptVersion != prompt || tc.failure == reviewer.AuthorizationChanged && (r.VerdictRisk != "" || r.VerdictCategory != "" || !strings.Contains(string(data), `"first_failing_check":"authorization_changed"`)) {
				t.Fatal(string(data))
			}
			wantPrimaryModel := "primary-model"
			switch tc.name {
			case "google":
				wantPrimaryModel = "gemini-decision-1"
			case "switch provider":
				wantPrimaryModel = "gpt-6.1-terra"
			}
			var event reviewer.Diagnostics
			if err != nil || json.Unmarshal(data, &event) != nil || event != r.Diagnostics || event.PrimaryModel != wantPrimaryModel || event.EscalationModel != "gpt-6.1-terra" || strings.Contains(string(data), "PRIVATE") || strings.Contains(string(data), "private-") {
				t.Fatal(err, string(data))
			}
		})
	}
}
