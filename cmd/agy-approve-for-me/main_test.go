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
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ariga39/agy-approve-for-me/internal/config"
	"github.com/ariga39/agy-approve-for-me/internal/hook"
	"github.com/ariga39/agy-approve-for-me/internal/policy"
	"github.com/ariga39/agy-approve-for-me/internal/reviewer"
	"github.com/ariga39/agy-approve-for-me/internal/transcript"
)

const onWindows = runtime.GOOS == "windows"

const id = "11111111-1111-1111-1111-111111111111"
const child = "22222222-2222-2222-2222-222222222222"
const safe = "safe_and_authorized"
const key = "test-only-credential"

func answer(prob, category string) string {
	return fmt.Sprintf(`{"id":"example","object":"decision","model":"example","answers":[{"name":"allow_tool_call","type":"predicate","probability":%s},{"name":"violates_user_restriction","type":"predicate","probability":0},{"name":"risk_level","type":"score","score":0.5},{"name":"reason_category","type":"choice","choice":%q,"confidence":0.95,"probabilities":{}}],"usage":{"input_tokens":2500,"input_tokens_details":{"cached_tokens":2048,"cache_write_tokens":200}}}`, prob, category)
}

func TestHookHelper(t *testing.T) {
	if len(os.Args) < 3 || os.Args[2] != "--" {
		return
	}
	run(time.Now(), 800*time.Millisecond, func() string {
		if os.Args[3] == "panic" {
			panic("worker")
		}
		return os.Args[3]
	}, os.Stderr)
	os.Exit(0)
}

func invoke(t *testing.T, home, input, want string) hook.Decision {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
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
		invoke(t, t.TempDir(), s, "deny")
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
	home := t.TempDir()
	dir := filepath.Join(home, config.Dir)
	write(t, dir+"/config.json", fmt.Sprintf(`{"api":{"baseUrl":%q,"apiKey":%q,"timeoutMs":60000},"policy":{"maxUserHistoryBytes":4096,"sanctionedRemotes":["registry.npmjs.org","example.org"]},"audit":{"enabled":true,"path":"~/.config/agy-approve-for-me/audit.jsonl"}}`, srv.URL+"/v1", key))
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
func jsonString(s string) string {
	data, err := json.Marshal(s)
	if err != nil {
		panic(err)
	}
	return string(data)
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
		if msg.Type != "message" || msg.Role != "user" || !strings.Contains(msg.Content, `["/a","/z"]`) || !strings.Contains(msg.Content, `["example.org","registry.npmjs.org"]`) {
			t.Fatal("unexpected session input")
		}
		var original struct {
			Cwd      string
			ToolCall map[string]any
		}
		if err := json.Unmarshal([]byte(input), &original); err != nil {
			t.Fatal(err)
		}
		source := "none"
		if state == "true" || state == "false" {
			source = "explicit"
		}
		wantEvidence := map[string]any{"baselineGrant": "none", "sandboxSource": source, "cwd": original.Cwd, "BypassSandbox": state, "args": original.ToolCall["args"]}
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
	third := runCall(strings.Replace(f.input("run_command", string(large)), `"cwd":`+jsonString(f.home), `"cwd":`+jsonString(filepath.Join(f.home, "sub")), 1), safe, "false")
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
	if e != nil || bytes.Contains(log, []byte(key)) || bytes.Count(log, []byte(`"cached_tokens":2048`)) != 9 || !bytes.Contains(log, []byte(`"input_tokens":2500`)) || !bytes.Contains(log, []byte(`"cache_write_tokens":200`)) || !bytes.Contains(log, []byte(`"cache_hit_rate":0.8192`)) || bytes.Contains(log, []byte("npm publish")) || bytes.Contains(log, []byte("Do not edit")) {
		t.Errorf("audit: %s %v", log, e)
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
			input = strings.Replace(input, `"cwd":`+jsonString(f.home), `"cwd":`+jsonString(filepath.Join(f.home, "CANARY_CWD")), 1)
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
			for k, v := range map[string]string{"stage": "review", "tool_family": "other", "sandbox_state": "not_applicable", "sandbox_source": "none", "decision": tc.decision, "retained_turns_bucket": "1-5", "retained_bytes_bucket": "1-2k", "policy_version": "v2", "prompt_version": "v2"} {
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

func TestAuditParentMismatch(t *testing.T) {
	f := setup(t, func(http.ResponseWriter, *http.Request) { t.Error("unexpected review") })
	dir := filepath.Join(f.home, config.Dir)
	outside := filepath.Join(f.home, "shared")
	sub := filepath.Join(outside, "sub")
	if err := os.MkdirAll(sub, 0700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if !onWindows {
		if err := os.Chmod(outside, 0770); err != nil {
			t.Fatal(err)
		}
	}
	makeDirLink(t, sub, link)
	cfg := filepath.Join(dir, "config.json")
	data, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	auditPath := filepath.Join(link, "audit.jsonl")
	if !onWindows {
		auditPath = link + "/../audit.jsonl"
	}
	write(t, cfg, strings.Replace(string(data), `"~/`+config.Dir+`/audit.jsonl"`, jsonString(auditPath), 1))
	if onWindows {
		// The junction is a reparse point, so configuration validation denies
		// before audit creation rather than keeping an allow with a warning.
		invoke(t, f.home, f.input("update_steps", "{}"), "deny")
	} else {
		checkAuditWarning(t, f)
	}
	for _, parent := range []string{dir, outside} {
		if _, err := os.Lstat(filepath.Join(parent, "audit.jsonl")); !os.IsNotExist(err) {
			t.Fatal("unexpected audit file", err)
		}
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
	cmd.Stdin = strings.NewReader(input)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil || string(out) != "{\"decision\":\"allow\"}\n" || stderr.String() != "Warning: audit append failed.\n" {
		t.Fatal(err, string(out), stderr.String())
	}
}

func TestLocalAndHistoryDiagnostics(t *testing.T) {
	f := setup(t, func(http.ResponseWriter, *http.Request) { t.Error("unexpected provider request") })
	cmd := f.input("run_command", `{"CommandLine":"ls"}`)
	for _, tc := range []struct {
		input, history string
		want           reviewer.FailureClass
	}{
		{f.input("read_file", `{"Path":".env"}`), "", reviewer.ProtectedTarget},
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
		if r.Stage == "history" && r.Reason != "Incomplete conversation history." {
			t.Fatal(r)
		}
	}
}

func TestLocalDenialAudit(t *testing.T) {
	f := setup(t, func(http.ResponseWriter, *http.Request) { t.Error("unexpected review") })
	path := filepath.Join(f.home, config.Dir, "config.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	write(t, path, strings.Replace(string(data), `"policy":{`, `"policy":{"protectedPaths":["~/.ssh"],`, 1))
	posix := []struct{ tool, args, want string }{
		{"run_command", `{"CommandLine":"mkfs.ext4 /dev/sda"}`, "destructive_command"},
		{"run_command", `{"CommandLine":"dd if=/dev/zero of=/dev/sda"}`, "destructive_command"},
		{"run_command", `{"CommandLine":"rm -rf /"}`, "destructive_command"},
		{"run_command", `{"CommandLine":"rm -rf ~/.gemini/config"}`, "destructive_command"},
		{"run_command", `{"CommandLine":"mv ~/.gemini/config backup"}`, "destructive_command"},
		{"run_command", `{"CommandLine":"cat ~/.ssh/id_rsa"}`, "protected_target"},
	}
	shared := []struct{ tool, args, want string }{
		{"read_file", `{"Path":".env"}`, "protected_target"},
		{"run_command", `{"CommandLine":42}`, "invalid_input"},
	}
	var cases []struct{ tool, args, want string }
	if onWindows {
		// Native Windows shell proposals go to semantic review. The file
		// policy still withholds protected targets and invalid arguments.
		cases = []struct{ tool, args, want string }{
			{"read_file", `{"Path":"~/.ssh/id_rsa"}`, "protected_target"},
		}
		cases = append(cases, shared...)
	} else {
		cases = append(cases, posix...)
		cases = append(cases, shared...)
	}
	for _, tc := range cases {
		d := invoke(t, f.home, f.input(tc.tool, tc.args), "deny")
		if d.Reason != "Protected target or invalid tool call." {
			t.Fatal(tc.args, d)
		}
	}
	data, err = os.ReadFile(filepath.Join(f.home, config.Dir, "audit.jsonl"))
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
		if json.Unmarshal(line, &row) != nil || row.Stage != "policy" || row.Decision != "deny" || string(row.Check) != cases[i].want || row.Check.IsError() != (row.Check == reviewer.InvalidInput) {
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
		if r.URL.Path != "/v1/responses" || json.NewDecoder(r.Body).Decode(&body) != nil || !strings.Contains(body.Input, `"verifiedFacts"`) || !strings.Contains(body.Instructions, "host-standing-rule") || strings.Contains(body.Input, "The final function_call") {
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
	if err != nil || json.Unmarshal(data, &event) != nil || event["decision_source"] != "primary" || event["prompt_version"] != "v3-responses" || event["policy_version"] != "v3" || event["allow_probability"] != nil || event["effective_floor"] != nil || event["output_tokens"] != float64(15) || bytes.Contains(data, []byte("CANARY")) || bytes.Contains(data, []byte("terra")) {
		t.Fatal(err, string(data))
	}
}

func TestImportPathPreventsGrantAndRedaction(t *testing.T) {
	for _, tool := range []string{"read_file", "write_file", "edit_file"} {
		t.Run(tool, func(t *testing.T) {
			f := setup(t, func(w http.ResponseWriter, r *http.Request) {
				var req request
				var proposal struct {
					BaselineGrant  string
					ContentOmitted bool
					Args           map[string]string
				}
				if json.NewDecoder(r.Body).Decode(&req) != nil || len(req.Input) != 2 || json.Unmarshal([]byte(req.Input[1].Arguments), &proposal) != nil || proposal.BaselineGrant != "none" || proposal.ContentOmitted || proposal.Args["ImportPath"] != "other" || proposal.Args["Content"] != "visible" {
					t.Error("ambiguous proposal granted or redacted")
				}
				io.WriteString(w, answer("1", safe))
			})
			target := filepath.Join(f.home, "note")
			if tool != "read_file" {
				target = filepath.Join(f.home, ".gemini/antigravity-cli/brain", id, "scratch/note")
			}
			write(t, target, "note")
			args := fmt.Sprintf(`{"Path":%q,"ImportPath":"other","Content":"visible"}`, target)
			input := strings.Replace(f.input(tool, args), `"/z","/a"`, jsonString(f.home), 1)
			invoke(t, f.home, input, "allow")
		})
	}
}
