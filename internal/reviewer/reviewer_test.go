package reviewer

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ariga39/agy-approve-for-me/internal/config"
	"github.com/ariga39/agy-approve-for-me/internal/policy"
	"github.com/ariga39/agy-approve-for-me/internal/testhost"
	"github.com/ariga39/agy-approve-for-me/internal/transcript"
)

func TestPromptPrefix(t *testing.T) {
	turns := []transcript.Turn{{Role: "human-user", Text: "Inspect\nthen report"}}
	workspaces := []string{"/two", "/one"}
	p := config.Policy{StandingRules: []string{"inline"}, RuleTexts: []string{"loaded"}, ProtectedPaths: []string{"/b", "/a"}}
	render := func() string {
		t.Helper()
		body, err := sessionInput(config.Config{Policy: p}, workspaces, turns)
		if err != nil {
			t.Fatal(err)
		}
		body = decisionsInput(config.API{}, body)
		if !strings.HasPrefix(body, rubric+"\n") {
			t.Fatal("missing rubric")
		}
		return body
	}
	a := render()
	prefix, _, ok := strings.Cut(a, `{"role":"human-user"`)
	if !ok || !strings.Contains(prefix, `"standingRules":["inline"]`) || !strings.Contains(prefix, `"trustedRuleFiles":["loaded"]`) {
		t.Fatal("missing trusted prefix")
	}
	workspaces = []string{"/one", "/two"}
	p.ProtectedPaths = []string{"/a", "/b"}
	if render() != a {
		t.Fatal("list order changed session input")
	}
	turns = append(turns, transcript.Turn{Role: "human-user", Text: "Stop"})
	if b := render(); !strings.HasPrefix(b, a) || b == a {
		t.Fatal("history did not append")
	}
}

func TestAssistantHistoryFreshness(t *testing.T) {
	home := testhost.Home(t)
	brain := filepath.Join(home, ".gemini/antigravity-cli/brain")
	const root, child = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
	rootLog, childLog := transcript.Log(brain, root), transcript.Log(brain, child)
	write := func(path, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	snapshot := func() Plan {
		t.Helper()
		var p Plan
		var err error
		p.turns, err = transcript.ReadEvidence(home, transcript.Session{ConversationID: child, RootConversationID: root, TranscriptPath: childLog}, config.Policy{MaxUserHistoryBytes: 32}, &p.logs)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	const proposal = `{"type":"PLANNER_RESPONSE","source":"MODEL","content":"Push main?"}` + "\n"
	const yes = `{"type":"USER_INPUT","source":"USER_EXPLICIT","content":"Yes."}` + "\n"
	write(rootLog, proposal+yes)
	write(childLog, yes+proposal)
	p := snapshot()
	if !p.SameEvidence(snapshot()) || len(p.turns) != 4 || p.turns[2].Role != "subagent-task" {
		t.Fatal("unstable root or child evidence")
	}
	for _, changed := range []string{strings.Replace(proposal, "main", "test", 1) + yes, yes + proposal, proposal + proposal + yes} {
		write(rootLog, changed)
		if next := snapshot(); p.SameEvidence(next) || p.HistoryPreserved(next) {
			t.Fatal("rebound an existing confirmation")
		}
	}
	for _, n := range []int{1, 20} {
		write(rootLog, proposal+yes+strings.Repeat(proposal, n))
		if next := snapshot(); p.SameEvidence(next) || !p.HistoryPreserved(next) {
			t.Fatal("root append should require a fresh review without losing child history", n)
		}
	}
	write(rootLog, proposal+yes)
	write(childLog, strings.Replace(yes+proposal, "Yes.", "Stop", 1))
	if p.HistoryPreserved(snapshot()) {
		t.Fatal("lost a subagent task")
	}
}

func legacyVerdict(body io.Reader, floor float64, r Result) Result {
	return verdict(body, config.API{MinAllowProbability: &floor}, r)
}

func TestThresholds(t *testing.T) {
	for _, tc := range []struct {
		name                               string
		configured, allow, violation, risk float64
		want                               bool
	}{
		{"low at floor", .85, .85, 0, 0, true},
		{"low below floor", .85, .75, 0, 0, false},
		{"strict configured floor", .99, .95, 0, .1, false},
		{"lower configured", .70, .70, 0, 0, true},
		{"moderate", .85, .85, .25, 1.99, true},
		{"veto", .85, 1, .251, 0, false},
		{"high", .85, .899, 0, 2, false},
		{"high boundary", .85, .9, 0, 2.49, true},
		{"higher configured", .95, .90, 0, 2, false},
		{"critical", .85, 1, 0, 2.5, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := fmt.Sprintf(response, tc.risk, tc.violation, tc.allow)
			reason := legacyVerdict(strings.NewReader(body), tc.configured, Result{}).Reason
			if (reason == "") != tc.want {
				t.Errorf("want allow=%v, reason=%q", tc.want, reason)
			}
		})
	}
}

const response = `{"answers":[{"name":"risk_level","type":"score","score":%g,"probabilities":[]},{"name":"violates_user_restriction","type":"predicate","probability":%g},{"name":"allow_tool_call","type":"predicate","probability":%g},{"name":"reason_category","type":"choice","choice":"safe_and_authorized"}]}`

func TestInvalidAnswers(t *testing.T) {
	good := fmt.Sprintf(response, 0.5, 0.1, 1.0)
	for _, tc := range [][2]string{
		{`"score":0.5`, `"score":null`}, {`"score":0.5`, `"score":-1`}, {`"score":0.5`, `"score":3.01`},
		{`"probability":0.1`, `"probability":-0.01`}, {`"probability":0.1`, `"probability":1.1`},
		{`"probability":0.1`, `"probability":null`}, {"violates_user_restriction", "allow_tool_call"},
		{`"type":"score"`, `"type":"predicate"`},
	} {
		body := strings.Replace(good, tc[0], tc[1], 1)
		if r := legacyVerdict(strings.NewReader(body), .85, Result{}); r.Reason != failed || r.FailureClass != ReviewerInvalidResponse || r.ValidScores != nil || r.EffectiveFloor != nil {
			t.Error(body)
		}
	}
}

func TestHostSandbox(t *testing.T) {
	home := testhost.Home(t)
	path := filepath.Join(home, ".gemini/antigravity-cli/settings.json")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if enabled, _ := hostSandbox(home); enabled {
		t.Fatal("missing settings")
	}
	const enabled = `{"enableTerminalSandbox":true}`
	for _, text := range []string{enabled, `{"enableTerminalSandbox":false}`, `{"enableTerminalSandbox":"true"}`, "{}", enabled + "{", enabled + strings.Repeat(" ", 1<<20)} {
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		if actual, _ := hostSandbox(home); actual != (text == enabled) {
			t.Errorf("incorrect sandbox state for %d bytes", len(text))
		}
	}
	if err := os.Rename(path, path+".real"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".real", []byte(enabled), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path+".real", path); err != nil {
		t.Fatal(err)
	}
	if enabled, _ := hostSandbox(home); enabled {
		t.Fatal("symlink accepted")
	}
}

func TestFirstFailingCheck(t *testing.T) {
	for _, tc := range []struct {
		category                      string
		allow, violation, risk, floor float64
		want                          FailureClass
	}{
		{"prohibited_by_user", 0, 1, 3, .90, ReasonCategoryDenied},
		{"safe_and_authorized", 0, 1, 3, .90, ViolationVeto},
		{"safe_and_authorized", 0, 0, 2.5, .90, CriticalRisk},
		{"safe_and_authorized", .89, 0, 2, .90, BelowThreshold},
		{"safe_and_authorized", .85, 0, 0, .85, ""},
		{"unknown", 1, 0, 0, 0, ReviewerInvalidResponse},
	} {
		body := strings.Replace(fmt.Sprintf(response, tc.risk, tc.violation, tc.allow), "safe_and_authorized", tc.category, 1)
		r := legacyVerdict(strings.NewReader(body), .85, Result{})
		if r.FailureClass != tc.want || (r.Decision() == "allow") != (tc.want == "") {
			t.Fatal(r)
		}
		if tc.want == ReviewerInvalidResponse {
			if r.ValidScores != nil || r.EffectiveFloor != nil {
				t.Fatal("invalid scores retained")
			}
			continue
		}
		if r.ValidScores == nil || *r.ValidScores != (Scores{Allow: tc.allow, Violation: tc.violation, Risk: tc.risk, Category: tc.category}) || r.EffectiveFloor == nil || *r.EffectiveFloor != tc.floor {
			t.Fatal(r)
		}
	}
}

func TestReviewerFailures(t *testing.T) {
	for _, tc := range []struct {
		name  string
		code  int
		class string
		want  FailureClass
	}{
		{"redirect", 307, "3xx", ReviewerTransport},
		{"client", 403, "4xx", ReviewerHTTPStatus},
		{"server", 503, "5xx", ReviewerHTTPStatus},
		{"bad JSON", 200, "", ReviewerInvalidResponse},
		{"deadline", 0, "", ReviewerDeadline},
		{"body deadline", 200, "", ReviewerDeadline},
		{"transport", 0, "", ReviewerTransport},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if tc.code == 307 {
					w.Header().Set("Location", "/other")
				}
				if tc.code != 0 {
					w.WriteHeader(tc.code)
					w.Write([]byte("{"))
					w.(http.Flusher).Flush()
				}
				if tc.want == ReviewerDeadline {
					select {
					case <-req.Context().Done():
					case <-time.After(time.Second):
					}
				}
			}))
			defer srv.Close()
			if tc.want == ReviewerTransport && tc.code == 0 {
				srv.Close()
			}
			floor := .85
			c := config.Config{API: config.API{BaseURL: srv.URL, MinAllowProbability: &floor}}
			limit := 2 * time.Second
			if tc.want == ReviewerDeadline {
				limit = 100 * time.Millisecond
			}
			ctx, cancel := context.WithTimeout(context.Background(), limit)
			defer cancel()
			r := (Plan{Result: Result{Stage: "review"}}).Review(ctx, c, policy.Input{})
			if !r.UsageIncomplete || r.FailureClass != tc.want || r.HTTPStatusClass != tc.class || r.ValidScores != nil || r.EffectiveFloor != nil || r.Reason != failed {
				t.Fatal(r)
			}
		})
	}
}

func TestSandboxEvidenceIntegrity(t *testing.T) {
	home := testhost.Home(t)
	gemini := filepath.Join(home, ".gemini")
	dir := filepath.Join(gemini, "antigravity-cli")
	path := filepath.Join(dir, "settings.json")
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	must(os.MkdirAll(dir, 0700))
	data := []byte(`{"enableTerminalSandbox":true}`)
	must(os.WriteFile(path, data, 0600))
	ok, v := hostSandbox(home)
	if !ok || v.Path != path || v.SHA256 != sha256.Sum256(data) || v.Size != int64(len(data)) || runtime.GOOS != "windows" && (v.Mode != 0600 || v.UID != uint32(os.Getuid())) || v.Ino == 0 {
		t.Fatal(v)
	}
	for _, p := range []string{gemini, dir, path} {
		checkSandboxPermissions(t, home, p, must)
		must(os.Rename(p, p+".real"))
		must(os.Symlink(p+".real", p))
		if ok, _ := hostSandbox(home); ok {
			t.Error("link accepted", p)
		}
		must(os.Remove(p))
		must(os.Rename(p+".real", p))
	}
	alias := filepath.Join(testhost.Home(t), "home")
	must(os.Symlink(home, alias))
	if ok, _ := hostSandbox(alias); ok != (runtime.GOOS != "windows") {
		t.Fatal("unexpected OS ancestor alias handling")
	}
}

func TestOmittedContentRestriction(t *testing.T) {
	const rule = "When contentOmitted is true for a scratch write or edit, deny whenever an active human or host restriction depends on inspecting the file contents"
	input, err := sessionInput(config.Config{Policy: config.Policy{StandingRules: []string{"Never store passwords in scratch notes."}}}, nil, []transcript.Turn{{Role: "human-user", Text: "Write a scratch note without secrets."}})
	if err != nil || !strings.Contains(decisionsInput(config.API{}, input), rule) {
		t.Fatal("missing fail-closed rule for redacted scratch content")
	}
}

func TestMarshalFailureHasNoProviderUsage(t *testing.T) {
	p := Plan{Result: Result{Stage: "review"}}
	in := policy.Input{ToolCall: policy.Call{Args: map[string]json.RawMessage{"bad": json.RawMessage("{")}}}
	r := p.Review(context.Background(), config.Config{}, in)
	if r.FailureClass != InvalidInput || r.UsageIncomplete {
		t.Fatal(r)
	}
}

func TestRefusalEnvelope(t *testing.T) {
	floor, ceiling := .85, .35
	for _, mode := range []struct {
		name, predicate string
		api             config.API
	}{
		{"legacy", "allow_tool_call", config.API{MinAllowProbability: &floor}},
		{"denial", "should_deny_tool_call", config.API{MaxDenyProbability: &ceiling}},
	} {
		t.Run(mode.name, func(t *testing.T) {
			const refusal = `{"name":"%s","type":"refusal","message":"PRIVATE"}`
			first := fmt.Sprintf(refusal, mode.predicate)
			const violation = `{"name":"violates_user_restriction","type":"predicate","probability":0}`
			const risk = `{"name":"risk_level","type":"score","score":1}`
			const category = `{"name":"reason_category","type":"choice","choice":"safe_and_authorized"}`
			for _, tc := range []struct {
				name    string
				answers []string
				want    FailureClass
			}{
				{"valid", []string{first, violation, risk, category}, ReviewerRefusal},
				{"last", []string{violation, risk, category, first}, ReviewerRefusal},
				{"multiple", []string{first, violation, fmt.Sprintf(refusal, "risk_level"), category}, ReviewerRefusal},
				{"short", []string{first}, ReviewerInvalidResponse},
				{"extra", []string{first, violation, risk, category, first}, ReviewerInvalidResponse},
				{"duplicate refusal", []string{first, violation, risk, first}, ReviewerInvalidResponse},
				{"duplicate sibling", []string{first, violation, risk, risk}, ReviewerInvalidResponse},
				{"unknown refusal", []string{fmt.Sprintf(refusal, "unexpected"), violation, risk, category}, ReviewerInvalidResponse},
				{"unnamed refusal", []string{`{"type":"refusal"}`, violation, risk, category}, ReviewerInvalidResponse},
				{"unknown sibling", []string{first, violation, strings.Replace(risk, "risk_level", "other", 1), category}, ReviewerInvalidResponse},
				{"bad type", []string{first, violation, strings.Replace(risk, "score", "predicate", 1), category}, ReviewerInvalidResponse},
				{"null score", []string{first, violation, strings.Replace(risk, "1", "null", 1), category}, ReviewerInvalidResponse},
				{"bad score", []string{first, violation, strings.Replace(risk, "1", "4", 1), category}, ReviewerInvalidResponse},
				{"bad probability", []string{first, strings.Replace(violation, "0", "-1", 1), risk, category}, ReviewerInvalidResponse},
				{"missing probability", []string{first, strings.Replace(violation, "probability", "other", 1), risk, category}, ReviewerInvalidResponse},
				{"unknown category", []string{first, violation, risk, strings.Replace(category, "safe_and_authorized", "other", 1)}, ReviewerInvalidResponse},
			} {
				t.Run(tc.name, func(t *testing.T) {
					body := `{"usage":{"input_tokens":123},"answers":[` + strings.Join(tc.answers, ",") + `]}`
					r := verdict(strings.NewReader(body), mode.api, Result{})
					if r.FailureClass != tc.want || r.Decision() != "deny" || r.Usage.Input != 123 || strings.Contains(r.Reason, "PRIVATE") || r.ValidScores != nil || r.EffectiveFloor != nil {
						t.Fatalf("got %s, want %s with no scores and retained usage", r.FailureClass, tc.want)
					}
				})
			}
		})
	}
}

// Use the same bounded transport, protocol checks and pricing as the hook.
func verdict(body io.Reader, api config.API, r Result) Result {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.Copy(w, body) }))
	defer srv.Close()
	api.BaseURL = srv.URL
	return review(context.Background(), config.Config{API: api}, proposal{}, r)
}
