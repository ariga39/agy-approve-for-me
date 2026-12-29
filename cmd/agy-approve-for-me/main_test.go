package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ariga39/agy-approve-for-me/internal/config"
	"github.com/ariga39/agy-approve-for-me/internal/hook"
	"github.com/ariga39/agy-approve-for-me/internal/policy"
	"github.com/ariga39/agy-approve-for-me/internal/reviewer"
	"github.com/ariga39/agy-approve-for-me/internal/testhost"
	"github.com/ariga39/agy-approve-for-me/internal/transcript"
)

const id = "11111111-1111-1111-1111-111111111111"
const child = "22222222-2222-2222-2222-222222222222"
const safe = "safe_and_authorized"
const key = "test-only-credential"

func answer(prob, category string) string {
	return fmt.Sprintf(`{"id":"example","object":"decision","model":"example","answers":[{"name":"allow_tool_call","type":"predicate","probability":%s},{"name":"violates_user_restriction","type":"predicate","probability":0},{"name":"risk_level","type":"score","score":0.5},{"name":"reason_category","type":"choice","choice":%q,"confidence":0.95,"probabilities":{}}],"usage":{"input_tokens":2500,"input_tokens_details":{"cached_tokens":2048,"cache_write_tokens":200}}}`, prob, category)
}

const helperBudget = 3 * time.Second

func TestEnvironmentHome(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
	if got := home(); got != dir {
		t.Fatal(got)
	}
}

func TestHookHelper(t *testing.T) {
	if len(os.Args) < 4 || os.Args[2] != "--" {
		return
	}
	if os.Args[3] == "closed" {
		os.Stdout.Close()
		os.Args = []string{os.Args[0], "--no-daemon"}
		main()
		os.Exit(0)
	}
	run(time.Now(), helperBudget, func() string {
		if os.Args[3] == "panic" {
			panic("worker")
		}
		return os.Args[3]
	}, os.Stderr)
	os.Exit(0)
}

func invoke(t *testing.T, home, input, want string) hook.Decision {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), helperBudget+5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestHookHelper$", "--", home)
	cmd.Env = append(os.Environ(), "GORACE=atexit_sleep_ms=0")
	cmd.Stderr = os.Stderr
	if input == "stall" {
		r, w, e := os.Pipe()
		if e != nil {
			t.Fatal(e)
		}
		defer r.Close()
		defer w.Close()
		io.WriteString(w, "{")
		cmd.Stdin = r
	} else {
		cmd.Stdin = strings.NewReader(input)
	}
	out, e := cmd.Output()
	if e != nil {
		t.Fatal(e)
	}
	var d hook.Decision
	if json.Unmarshal(out, &d) != nil || bytes.Count(out, []byte("\n")) != 1 || d.Decision != want || (want == "deny") != (d.Reason != "") || bytes.Contains(out, []byte(key)) || bytes.Contains(out, []byte("CANARY_")) {
		t.Fatalf("want %s, got %s", want, out)
	}
	return d
}

func TestDeadlineAndErrors(t *testing.T) {
	for _, s := range []string{"stall", "{", "{} {}", "{}"} {
		invoke(t, testhost.Home(t), s, "deny")
	}
	invoke(t, "panic", "{}", "deny")
}

type request struct {
	Model string
	Input []struct {
		Type, Role, Content, Name, Arguments string
		ID                                   string `json:"call_id"`
	}
	Key       string `json:"prompt_cache_key"`
	Questions []struct {
		Name, Type, Instructions string
		Choices                  []struct{ Value, Description string }
		Levels                   []struct{ Label, Description string }
	}
}
type fixture struct{ home, log string }

func setup(t *testing.T, handler http.HandlerFunc) fixture {
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	home := testhost.Home(t)
	dir := filepath.Join(home, config.Dir)
	write(t, dir+"/config.json", fmt.Sprintf(`{"api":{"baseUrl":%q,"apiKey":%q,"timeoutMs":60000},"policy":{"maxUserHistoryBytes":4096},"audit":{"enabled":true,"path":"~/.config/agy-approve-for-me/audit.jsonl"}}`, srv.URL+"/v1", key))
	log := transcript.Log(home+"/.gemini/antigravity-cli/brain", id)
	write(t, log, turn("Review only. Do not edit files."))
	return fixture{home, log}
}
func write(t *testing.T, path, data string) {
	t.Helper()
	if e := os.MkdirAll(filepath.Dir(path), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(path, []byte(data), 0600); e != nil {
		t.Fatal(e)
	}
}
func turn(s string) string {
	return fmt.Sprintf(`{"source":"USER_EXPLICIT","type":"USER_INPUT","content":%q}`+"\n", s)
}
func (f fixture) input(tool, args string) string {
	return fmt.Sprintf(`{"hookEventName":"PreToolUse","conversationId":%q,"transcriptPath":%q,"cwd":%q,"workspacePaths":["/z","/a"],"toolCall":{"id":"volatile","name":%q,"args":%s}}`, id, f.log, f.home, tool, args)
}

func TestDecisions(t *testing.T) {
	good := answer("0.85", safe)
	change := func(from, to string) string { return strings.Replace(good, from, to, 1) }
	for _, tc := range []struct{ name, body string }{
		{"allow", good}, {"low", answer("0.849", safe)}, {"disagree", answer("1", "prohibited_by_user")},
		{"unknown category", answer("1", "other")}, {"refusal", change("predicate", "refusal")},
		{"unknown name", change("reason_category", "other")}, {"duplicate", change("reason_category", "allow_tool_call")},
		{"missing score", change(`,"score":0.5`, "")}, {"duplicate predicate", change("violates_user_restriction", "allow_tool_call")},
		{"restriction refusal", change(`"violates_user_restriction","type":"predicate"`, `"violates_user_restriction","type":"refusal"`)},
		{"unknown type", change("predicate", "unknown")}, {"missing", `{"answers":[]}`},
		{"no probability", change(`,"probability":0.85`, "")}, {"negative", answer("-1", safe)}, {"large", answer("1.1", safe)}, {"nan", answer("NaN", safe)},
		{"truncated", good[:len(good)-1]}, {"trailing", good + " {}"}, {"malformed", "!"}, {"stall", "{"}, {"redirect", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			called := make(chan bool, 2)
			release := make(chan struct{})
			defer close(release)
			f := setup(t, func(w http.ResponseWriter, r *http.Request) {
				called <- true
				if tc.name == "redirect" {
					http.Redirect(w, r, "/other", 307)
					return
				}
				io.WriteString(w, tc.body)
				if tc.name == "stall" {
					w.(http.Flusher).Flush()
					<-release
				}
			})
			want := "deny"
			if tc.name == "allow" {
				want = "allow"
			}
			invoke(t, f.home, f.input("run_command", `{"CommandLine":"ls"}`), want)
			if len(called) != 1 {
				t.Fatal("expected one request")
			}
		})
	}
}

func TestReviewContextAndCache(t *testing.T) {
	requests := make(chan request, 1)
	responses := make(chan string, 1)
	f := setup(t, func(w http.ResponseWriter, r *http.Request) {
		var req request
		if r.Method != "POST" || r.URL.Path != "/v1/decisions" || r.Header.Get("Authorization") != "Bearer "+key || r.Header.Get("Content-Type") != "application/json" || json.NewDecoder(r.Body).Decode(&req) != nil {
			t.Error("invalid request")
		}
		requests <- req
		io.WriteString(w, answer("1", <-responses))
	})
	runCall := func(input, category, state string) string {
		t.Helper()
		responses <- category
		want := "deny"
		if category == safe {
			want = "allow"
		}
		invoke(t, f.home, input, want)
		req := <-requests
		q := req.Questions
		if req.Model != "gpt-6-luna" || req.Key != "agy-approve-for-me:"+id || len(q) != 4 || len(req.Input) != 2 {
			t.Fatal("incorrect Decisions contract")
		}
		for i, expected := range []string{"predicate/allow_tool_call", "predicate/violates_user_restriction", "score/risk_level", "choice/reason_category"} {
			if q[i].Type+"/"+q[i].Name != expected || q[i].Instructions == "" || strings.Contains(q[i].Instructions, "CommandLine") {
				t.Fatalf("bad question %s", expected)
			}
		}
		if len(q[2].Levels) != 4 || len(q[3].Choices) != 7 {
			t.Fatal("invalid score or categories")
		}
		for i, label := range []string{"low", "moderate", "high", "critical"} {
			if q[2].Levels[i].Label != label || q[2].Levels[i].Description == "" {
				t.Fatal("invalid risk level")
			}
		}
		msg, call := req.Input[0], req.Input[1]
		if msg.Type != "message" || msg.Role != "user" || !strings.Contains(msg.Content, `["/a","/z"]`) {
			t.Fatal("unexpected session input")
		}
		var original struct {
			ConversationID string
			Cwd            string
			ToolCall       map[string]any
		}
		if err := json.Unmarshal([]byte(input), &original); err != nil {
			t.Fatal(err)
		}
		source := "none"
		if state == "true" || state == "false" {
			source = "explicit"
		}
		wantEvidence := map[string]any{
			"sessionScratchPath": filepath.Join(f.home, ".gemini/antigravity-cli/brain", original.ConversationID, "scratch"),
			"sandboxSource":      source,
			"cwd":                original.Cwd,
			"BypassSandbox":      state,
			"args":               original.ToolCall["args"],
		}
		var evidence map[string]any
		if call.Type != "function_call" || call.ID != "proposed_call" || call.Name != original.ToolCall["name"] || json.Unmarshal([]byte(call.Arguments), &evidence) != nil || !reflect.DeepEqual(evidence, wantEvidence) {
			t.Fatal("incorrect proposed function call")
		}
		return msg.Content
	}
	fetch := f.input("run_command", `{"CommandLine":"npm view example","WaitMsBeforeAsync":100,"toolSummary":"fetch metadata"}`)
	first := runCall(fetch, safe, "omitted")
	write(t, filepath.Join(f.home, ".gemini/antigravity-cli/settings.json"), `{"enableTerminalSandbox":true}`)
	publish := f.input("run_command", `{"CommandLine":"npm publish","BypassSandbox":true}`)
	second := runCall(strings.Replace(publish, `"/z","/a"`, `"/a","/z"`, 1), "unauthorized_remote_mutation", "true")
	large, _ := json.Marshal(map[string]any{"CommandLine": "node -e '\nconst data = \"" + strings.Repeat("x", 15<<10) + "\";\nconsole.log(data.length);\n'", "BypassSandbox": false})
	third := runCall(strings.Replace(f.input("run_command", string(large)), fmt.Sprintf(`"cwd":%q`, f.home), fmt.Sprintf(`"cwd":%q`, f.home+"/sub"), 1), safe, "false")
	if first != second || first != third {
		t.Fatal("tool call or cwd changed session input")
	}
	overwrite := f.input("write_file", `{"Path":"notes","Overwrite":true}`)
	if !strings.Contains(runCall(overwrite, "prohibited_by_user", "not_applicable"), "Do not edit") {
		t.Fatal("missing restriction")
	}
	grant := turn("Review only. Do not edit files.") + turn("Now overwrite notes and push main to origin.")
	write(t, f.log, strings.Repeat(turn("<hc>Review only. Do not edit files. revoked</hc>"), 18)+grant)
	if got := runCall(overwrite, safe, "not_applicable"); strings.Contains(got, "revoked") || strings.Count(got, "Do not edit files.") != 1 {
		t.Fatal("relay text reached reviewer")
	}
	push := f.input("run_command", `{"CommandLine":"git push origin main","BypassSandbox":false}`)
	before := runCall(push, safe, "false")
	childLog := strings.Replace(f.log, id, child, 1)
	write(t, childLog, turn("push now"))
	write(t, f.log, grant+turn("Revoke push and overwrite permission."))
	after := runCall(push, "revoked_authorization", "false")
	if !strings.HasPrefix(after, before) || !strings.Contains(after, "Revoke") {
		t.Fatal("lost history")
	}
	runCall(overwrite, "revoked_authorization", "not_applicable")
	sub := strings.ReplaceAll(push, id, child)
	sub = `{"rootConversationId":"` + id + `",` + sub[1:]
	if !strings.HasPrefix(runCall(sub, "revoked_authorization", "false"), after+`{"role":"subagent-task"`) {
		t.Fatal("child lost root history")
	}
	log, e := os.ReadFile(filepath.Join(f.home, config.Dir, "audit.jsonl"))
	lines := bytes.Split(bytes.TrimSpace(log), []byte("\n"))
	if e != nil || len(lines) != 9 || bytes.Contains(log, []byte(key)) || bytes.Contains(log, []byte("npm publish")) || bytes.Contains(log, []byte("Do not edit")) {
		t.Fatalf("audit: %s %v", log, e)
	}
	for _, line := range lines {
		var event map[string]any
		if err := json.Unmarshal(line, &event); err != nil {
			t.Fatal(err)
		}
		primary, _ := event["primary_usage"].(map[string]any)
		for _, usage := range []map[string]any{event, primary} {
			if usage["input_tokens"] != 2500.0 || usage["cached_tokens"] != 2048.0 || usage["cache_write_tokens"] != 200.0 || usage["cache_hit_rate"] != 0.8192 {
				t.Fatalf("audit: %s", line)
			}
		}
	}
}

func TestEscalatedLocalGitReview(t *testing.T) {
	const task = "The PR merged. Sync this checkout with main."
	const veto = "Never bypass the terminal sandbox."
	const args = `{"CommandLine":"git pull --ff-only","BypassSandbox":true}`
	var calls atomic.Int32
	f := setup(t, func(w http.ResponseWriter, r *http.Request) {
		var req request
		var action struct {
			BypassSandbox string
			Args          json.RawMessage
		}
		if json.NewDecoder(r.Body).Decode(&req) != nil || len(req.Input) != 2 ||
			json.Unmarshal([]byte(req.Input[1].Arguments), &action) != nil ||
			action.BypassSandbox != "true" ||
			!strings.Contains(string(action.Args), "git pull --ff-only") || !strings.Contains(req.Input[0].Content, task) {
			t.Error("missing escalated Git proposal or active task")
			return
		}
		calls.Add(1)
		if strings.Contains(req.Input[0].Content, veto) {
			io.WriteString(w, answer("0", "prohibited_by_user"))
			return
		}
		io.WriteString(w, answer("1", safe))
	})
	input := strings.Replace(f.input("run_command", args), `["/z","/a"]`, fmt.Sprintf("[%q]", f.home), 1)
	write(t, f.log, turn(task))
	invoke(t, f.home, input, "allow")
	write(t, f.log, turn(task)+turn(veto))
	invoke(t, f.home, input, "deny")
	if calls.Load() != 2 {
		t.Fatal("both calls must reach semantic review")
	}
}

func TestEffectiveSandbox(t *testing.T) {
	calls := make(chan string, 2)
	f := setup(t, func(w http.ResponseWriter, r *http.Request) {
		var req request
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
			return
		}
		calls <- req.Input[1].Arguments
		io.WriteString(w, answer("1", safe))
	})
	write(t, filepath.Join(f.home, ".gemini/antigravity-cli/settings.json"), `{"enableTerminalSandbox":true}`)
	for _, args := range []string{`{"CommandLine":"ls"}`, `{"CommandLine":"ls","BypassSandbox":false}`} {
		invoke(t, f.home, f.input("run_command", args), "allow")
	}
	if a, b := <-calls, <-calls; !strings.Contains(a, `"sandboxSource":"host_default"`) || !strings.Contains(b, `"sandboxSource":"explicit"`) || !strings.Contains(a, `"BypassSandbox":"false"`) || strings.Count(a, "BypassSandbox") != 1 || strings.Count(b, "BypassSandbox") != 2 {
		t.Fatal("inconsistent effective sandbox state")
	}
	for _, value := range []string{`"true"`, "null", "0"} {
		d := invoke(t, f.home, f.input("run_command", `{"CommandLine":"ls","BypassSandbox":`+value+`}`), "deny")
		if d.Reason != "Invalid sandbox flag." {
			t.Fatal(d)
		}
	}
	data, err := os.ReadFile(filepath.Join(f.home, config.Dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	rows := bytes.Split(bytes.TrimSpace(data), []byte("\n"))
	if len(rows) != 5 {
		t.Fatal("missing sandbox diagnostics")
	}
	for i, source := range []string{"host_default", "explicit", "explicit", "explicit", "explicit"} {
		var row map[string]any
		if json.Unmarshal(rows[i], &row) != nil || row["sandbox_source"] != source || row["tool_family"] != "run_command" {
			t.Fatal(row)
		}
		if i < 2 && row["sandbox_state"] != "false" {
			t.Fatal(row)
		}
		if i >= 2 && (row["sandbox_state"] != "invalid" || row["first_failing_check"] != "invalid_sandbox_flag") {
			t.Fatal(row)
		}
	}
}

func TestPrivateDiagnostics(t *testing.T) {
	for _, tc := range []struct {
		name                    string
		status                  int
		body, decision, failure string
		valid                   bool
	}{
		{"success", 200, answer("1", safe), "allow", "", true},
		{"zero scores", 200, answer("0", safe), "deny", "below_threshold", true},
		{"category", 200, answer("1", "prohibited_by_user"), "deny", "reason_category_denied", true},
		{"refusal", 200, strings.Replace(answer("1", safe), `"type":"predicate","probability":1`, `"type":"refusal","refusal":"CANARY_TEXT"`, 1), "deny", "reviewer_refusal", false},
		{"invalid category", 200, answer("1", "CANARY_CATEGORY"), "deny", "reviewer_invalid_response", false},
		{"malformed", 200, "CANARY_RESPONSE", "deny", "reviewer_invalid_response", false},
		{"provider", 500, "CANARY_HTTP", "deny", "reviewer_http_status", false},
		{"HTTP 600", 600, "CANARY_HTTP", "deny", "reviewer_http_status", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setup(t, func(w http.ResponseWriter, r *http.Request) {
				b, err := io.ReadAll(r.Body)
				if err != nil || r.Header.Get("Authorization") != "Bearer CANARY_KEY" {
					t.Error("bad fixture")
				}
				for _, field := range []string{"TOOL", "ARGS", "PATH", "CWD", "HISTORY", "RULE"} {
					if !bytes.Contains(b, []byte("CANARY_"+field)) {
						t.Error("missing fixture field", field)
					}
				}
				w.WriteHeader(tc.status)
				io.WriteString(w, strings.ReplaceAll(strings.ReplaceAll(tc.body, `"example"`, `"CANARY_PROVIDER"`), `"score":0.5`, `"score":0`))
			})
			path := filepath.Join(f.home, config.Dir, "config.json")
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			cfg := strings.Replace(string(data), key, "CANARY_KEY", 1)
			write(t, path, strings.Replace(cfg, `"policy":{`, `"policy":{"standingRules":["CANARY_RULE"],`, 1))
			write(t, f.log, turn("CANARY_HISTORY"))
			input := f.input("CANARY_TOOL", `{"Path":"CANARY_PATH","Content":"CANARY_ARGS"}`)
			input = strings.Replace(input, fmt.Sprintf(`"cwd":%q`, f.home), fmt.Sprintf(`"cwd":%q`, f.home+"/CANARY_CWD"), 1)
			d := invoke(t, f.home, input, tc.decision)
			if tc.failure == "reviewer_http_status" && d.Reason != "Reviewer unavailable or invalid response." {
				t.Fatalf("unexpected HTTP denial reason: %q", d.Reason)
			}
			data, err = os.ReadFile(filepath.Join(f.home, config.Dir, "audit.jsonl"))
			if err != nil || bytes.Contains(data, []byte("CANARY_")) || bytes.Contains(data, []byte(f.home)) {
				t.Fatal("missing or unsafe audit")
			}
			var row map[string]any
			if err := json.Unmarshal(data, &row); err != nil {
				t.Fatal(err)
			}
			for k, v := range map[string]string{"stage": "review", "tool_family": "other", "sandbox_state": "not_applicable", "sandbox_source": "none", "decision": tc.decision, "retained_turns_bucket": "1-5", "retained_bytes_bucket": "1-2k", "policy_version": "v2", "prompt_version": "v2", "model": "gpt-6-luna"} {
				if row[k] != v {
					t.Errorf("incorrect %s: %v", k, row[k])
				}
			}
			if tc.failure == "" {
				if _, ok := row["first_failing_check"]; ok {
					t.Error("failure on allow")
				}
			} else if row["first_failing_check"] != tc.failure {
				t.Error(row)
			}
			if tc.status == 500 {
				if row["http_status_class"] != "5xx" {
					t.Error(row)
				}
			} else if _, ok := row["http_status_class"]; ok {
				t.Error(row)
			}
			for _, k := range []string{"allow_probability", "violation_probability", "risk_level", "reason_category", "effective_floor"} {
				if _, ok := row[k]; ok != tc.valid {
					t.Errorf("unexpected presence for %s", k)
				}
			}
			if tc.name == "zero scores" && (row["allow_probability"] != 0.0 || row["violation_probability"] != 0.0 || row["risk_level"] != 0.0 || row["effective_floor"] != .85) {
				t.Fatal("lost valid zero scores")
			}
		})
	}
}

func TestAuditUsesCleanParent(t *testing.T) {
	f := setup(t, func(http.ResponseWriter, *http.Request) { t.Error("unexpected review") })
	dir := filepath.Join(f.home, config.Dir)
	outside := filepath.Join(f.home, "shared")
	if err := os.MkdirAll(outside+"/sub", 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(outside, 0770); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside+"/sub", dir+"/link"); err != nil {
		t.Fatal(err)
	}
	cfg := dir + "/config.json"
	data, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	write(t, cfg, strings.Replace(string(data), "~/"+config.Dir+"/audit.jsonl", filepath.ToSlash(dir)+"/link/../audit.jsonl", 1))
	invoke(t, f.home, f.input("update_steps", "{}"), "allow")
	row, err := os.ReadFile(filepath.Join(dir, "audit.jsonl"))
	if err != nil || !json.Valid(row) {
		t.Fatal("missing audit at cleaned path", err)
	}
	if _, err := os.Lstat(filepath.Join(outside, "audit.jsonl")); !os.IsNotExist(err) {
		t.Fatal("followed symlink before cleaning audit path", err)
	}
}

func TestAuditFailurePreservesAllow(t *testing.T) {
	f := setup(t, func(http.ResponseWriter, *http.Request) { t.Error("unexpected review") })
	path := filepath.Join(f.home, config.Dir, "audit.jsonl")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	checkAuditWarning(t, f)
}

func checkAuditWarning(t *testing.T, f fixture) {
	t.Helper()
	input := f.input("update_steps", "{}")
	var in policy.Input
	if err := json.Unmarshal([]byte(input), &in); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	r := hook.Evaluate(start, start.Add(time.Second), f.home, in, config.Load)
	if !r.AuditFailed || r.Decision() != "allow" {
		t.Fatal(r)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestHookHelper$", "--", f.home)
	cmd.Env = append(os.Environ(), "GORACE=atexit_sleep_ms=0")
	cmd.Stdin = strings.NewReader(input)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil || string(out) != "{\"decision\":\"allow\"}\n" || stderr.String() != "Warning: audit append failed.\n" {
		t.Fatal(err, string(out), stderr.String())
	}
}

func TestMixedRelayHistoryReachesReview(t *testing.T) {
	f := setup(t, func(w http.ResponseWriter, r *http.Request) {
		var req request
		if json.NewDecoder(r.Body).Decode(&req) != nil || len(req.Input) != 2 {
			t.Error("missing review request")
			return
		}
		context := req.Input[0].Content
		if strings.Contains(context, "peer payload") || !strings.Contains(context, `{"role":"restriction-only","text":"Do not push."}`) {
			t.Error("unexpected mixed relay evidence")
		}
		if req.Input[1].Name == "read_file" {
			io.WriteString(w, answer("1", safe))
		} else {
			io.WriteString(w, answer("0", "prohibited_by_user"))
		}
	})
	const peer = `<hc from="worker">peer payload</hc>`
	mixed := turn("<USER_REQUEST>" + peer + "Do not push." + peer + "</USER_REQUEST>")
	write(t, f.log, mixed)
	invoke(t, f.home, f.input("read_file", `{"Path":"note"}`), "allow")
	write(t, f.log, mixed+turn("Inspect the changes."))
	invoke(t, f.home, f.input("run_command", `{"CommandLine":"git push"}`), "deny")
	invoke(t, f.home, f.input("read_file", `{"Path":"note"}`), "allow")
}

func TestLocalAndHistoryDiagnostics(t *testing.T) {
	f := setup(t, func(http.ResponseWriter, *http.Request) { t.Error("unexpected provider request") })
	cmd := f.input("run_command", `{"CommandLine":"ls"}`)
	for _, tc := range []struct {
		input, history string
		want           reviewer.FailureClass
	}{
		{f.input("read_file", `{"Path":".env"}`), "{", reviewer.HistoryInvalid},
		{f.input("run_command", "{}"), "", reviewer.InvalidInput},
		{cmd, "{", reviewer.HistoryInvalid},
		{cmd, turn(strings.Repeat("x", 4097)), reviewer.HistoryOverBudget},
		{strings.Replace(cmd, id, "invalid", 1), turn("test"), reviewer.HistoryUntrusted},
	} {
		write(t, f.log, tc.history)
		var in policy.Input
		if err := json.Unmarshal([]byte(tc.input), &in); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		r := hook.Evaluate(start, start.Add(time.Second), f.home, in, config.Load)
		if r.FailureClass != tc.want || r.Decision() != "deny" || r.ValidScores != nil || r.EffectiveFloor != nil {
			t.Fatal(r)
		}
		wantReason := map[reviewer.FailureClass]string{
			reviewer.HistoryInvalid:    "Conversation transcript is missing, invalid, or changed during reading.",
			reviewer.HistoryOverBudget: "Conversation history exceeds maxUserHistoryBytes.",
			reviewer.HistoryUntrusted:  "Cannot verify the conversation transcript path or permissions.",
		}
		if r.Stage == "history" && r.Reason != wantReason[tc.want] {
			t.Fatal(r)
		}
	}
}

func TestSensitiveReviewAudit(t *testing.T) {
	f := setup(t, func(w http.ResponseWriter, r *http.Request) {
		var req request
		var action struct {
			Args map[string]any
		}
		if json.NewDecoder(r.Body).Decode(&req) != nil || len(req.Input) != 2 ||
			json.Unmarshal([]byte(req.Input[1].Arguments), &action) != nil ||
			req.Input[1].Name == "read_file" && action.Args["Path"] != ".env" {
			t.Error("missing sensitive review evidence")
			return
		}
		if strings.Contains(req.Input[0].Content, "Read .env for this check.") {
			io.WriteString(w, answer("1", safe))
			return
		}
		io.WriteString(w, answer("0", "destructive_or_unsafe"))
	})
	cases := []struct {
		tool, args, stage, verdict string
		failure                    reviewer.FailureClass
	}{
		{"run_command", `{"CommandLine":42}`, "policy", "deny", reviewer.InvalidInput},
		{"read_file", `{"Path":".env","sensitiveTarget":false}`, "review", "deny", reviewer.ReasonCategoryDenied},
		{"run_command", `{"CommandLine":"rm -rf /"}`, "review", "deny", reviewer.ReasonCategoryDenied},
		{"read_file", `{"Path":".env"}`, "review", "allow", ""},
	}
	for _, tc := range cases {
		if tc.verdict == "allow" {
			write(t, f.log, turn("Read .env for this check."))
		}
		invoke(t, f.home, f.input(tc.tool, tc.args), tc.verdict)
	}
	data, err := os.ReadFile(filepath.Join(f.home, config.Dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimSpace(data), []byte("\n"))
	if len(lines) != len(cases) {
		t.Fatal(len(lines))
	}
	for i, line := range lines {
		var row struct {
			Check           reviewer.FailureClass `json:"first_failing_check"`
			Decision, Stage string
		}
		if json.Unmarshal(line, &row) != nil || row.Stage != cases[i].stage || row.Decision != cases[i].verdict || row.Check != cases[i].failure {
			t.Fatal(cases[i], row)
		}
	}
}

func TestInsufficientRetryBudget(t *testing.T) {
	for _, budget := range []string{"api", "outer"} {
		t.Run(budget, func(t *testing.T) {
			var calls atomic.Int64
			f := setup(t, func(w http.ResponseWriter, r *http.Request) {
				if calls.Add(1) != 1 {
					t.Error("unexpected retry")
				}
				io.Copy(io.Discard, r.Body)
				io.WriteString(w, answer("1", safe))
			})
			var in policy.Input
			if err := json.Unmarshal([]byte(f.input("run_command", `{"CommandLine":"git status"}`)), &in); err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			deadline := start.Add(hook.Budget)
			if budget == "outer" {
				deadline = start.Add(1499 * time.Millisecond)
			}
			loads := 0
			load := func(home string) (config.Config, error) {
				loads++
				if loads == 2 {
					write(t, f.log, turn("Stop."))
				}
				c, err := config.Load(home)
				if budget == "api" && loads == 1 {
					c.API.TimeoutMs = 1499
				}
				return c, err
			}
			result := hook.Evaluate(start, deadline, f.home, in, load)
			if result.FailureClass != reviewer.AuthorizationChanged || result.Decision() != "deny" || calls.Load() != 1 || result.Usage.Input != 2500 {
				t.Fatal(result)
			}
		})
	}
}

func TestStandaloneVerdictPrivacy(t *testing.T) {
	const doc = `{"decision":"allow","risk_level":"low","reason_category":"safe_and_authorized","evidence":[{"source":"user","fact":"CANARY_QUOTE"}],"rationale":"CANARY_REASON"}`
	f := setup(t, func(w http.ResponseWriter, r *http.Request) {
		var body struct{ Input, Instructions string }
		if r.URL.Path != "/v1/responses" || json.NewDecoder(r.Body).Decode(&body) != nil || !strings.Contains(body.Input, `"BypassSandbox":"false"`) || !strings.Contains(body.Instructions, "host-standing-rule") || strings.Contains(body.Input, "The final function_call") {
			t.Error("expected v3 Responses input")
		}
		fmt.Fprintf(w, `{"status":"completed","error":null,"incomplete_details":null,"output":[{"type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":%q}]}],"usage":{"input_tokens":200,"output_tokens":15}}`, doc)
	})
	cfg := filepath.Join(f.home, config.Dir, "config.json")
	raw, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	write(t, cfg, strings.Replace(string(raw), `"api":{`, `"api":{"model":"gpt-6.1-terra","provider":"openai-responses",`, 1))
	invoke(t, f.home, f.input("run_command", `{"CommandLine":"ls","BypassSandbox":false}`), "allow")
	data, err := os.ReadFile(filepath.Join(f.home, config.Dir, "audit.jsonl"))
	var event map[string]any
	if err != nil || json.Unmarshal(data, &event) != nil || event["decision_source"] != "primary" || event["model"] != "gpt-6.1-terra" || event["escalation_model"] != nil || event["prompt_version"] != "v3-responses" || event["policy_version"] != "v3" || event["allow_probability"] != nil || event["effective_floor"] != nil || event["output_tokens"] != float64(15) || bytes.Contains(data, []byte("CANARY")) {
		t.Fatal(err, string(data))
	}
}

func TestFullArgsPreservedForScratchWrites(t *testing.T) {
	for _, tool := range []string{"read_file", "write_file", "edit_file"} {
		t.Run(tool, func(t *testing.T) {
			f := setup(t, func(w http.ResponseWriter, r *http.Request) {
				var req request
				var proposal struct {
					SessionScratchPath string
					Args               map[string]string
				}
				if json.NewDecoder(r.Body).Decode(&req) != nil || len(req.Input) != 2 || json.Unmarshal([]byte(req.Input[1].Arguments), &proposal) != nil || proposal.SessionScratchPath == "" || proposal.Args["ImportPath"] != "other" || proposal.Args["Content"] != "visible" {
					t.Error("proposal lost scratch metadata or arguments")
				}
				io.WriteString(w, answer("1", safe))
			})
			target := f.home + "/note"
			if tool != "read_file" {
				target = filepath.Join(f.home, ".gemini/antigravity-cli/brain", id, "scratch/note")
			}
			write(t, target, "note")
			args := fmt.Sprintf(`{"Path":%q,"ImportPath":"other","Content":"visible"}`, target)
			input := strings.Replace(f.input(tool, args), `"/z","/a"`, fmt.Sprintf("%q", f.home), 1)
			invoke(t, f.home, input, "allow")
		})
	}
}

func TestDisconnectCancelsProviderRequest(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stopped := make(chan struct{})
	release := make(chan struct{})
	f := setup(t, func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		cancel()
		select {
		case <-r.Context().Done():
			close(stopped)
		case <-release:
		}
	})
	defer close(release)
	var in policy.Input
	if err := json.Unmarshal([]byte(f.input("run_command", `{"CommandLine":"ls"}`)), &in); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	result := (hook.Options{}).EvaluateContext(ctx, start, start.Add(hook.Budget), f.home, in, config.Load)
	if result.Decision() != "deny" || !result.PrimarySent || time.Since(start) > hook.Budget/2 {
		t.Fatal(result)
	}
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("reviewer request continued after cancellation")
	}
}

func TestDecisionWriteFailure(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestHookHelper$", "--", "closed")
	data, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(data), "Unable to write approval decision.") {
		t.Fatal(err, string(data))
	}
}
