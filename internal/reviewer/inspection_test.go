package reviewer

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ariga39/agy-approve-for-me/internal/config"
	"github.com/ariga39/agy-approve-for-me/internal/policy"
)

func inspectFixture(t *testing.T) *inspection {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "helper.js"), []byte("abcdef"), 0600); err != nil {
		t.Fatal(err)
	}
	return &inspection{limits: config.Inspection{Enabled: true, AllowedRoots: []string{root}, MaxRounds: 2, MaxCalls: 4, MaxTotalBytes: 32768, MaxBytesPerRead: 16384, MaxEntries: 100}, cwd: root, workspaces: []string{root}, minimum: time.Second}
}

func TestInspectionResolvePathCase(t *testing.T) {
	windows := runtime.GOOS == "windows"
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"Dev/Repo", "Scratch"} {
		if err := os.MkdirAll(filepath.Join(base, dir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	requestBase := base
	if windows {
		requestBase = strings.ToLower(base)
	}
	i := inspection{
		limits:     config.Inspection{AllowedRoots: []string{base + "/Dev"}},
		workspaces: []string{base + "/Dev/Repo"},
		cwd:        requestBase + "/DEV/repo",
		scratch:    base + "/Scratch",
	}
	for _, tc := range []struct {
		name string
		want bool
	}{
		{base + "/Dev/Repo/file", true},
		{base + "/Dev/repo/file", windows},
		{requestBase + "/dev/REPO", windows},
		{requestBase + "/dev/REPO/File", windows},
		{"File", windows},
		{requestBase + "/scratch", windows},
		{requestBase + "/scratch/File", windows},
		{base + "/Dev/Repo2/file", false},
		{base + "/Scratch2/file", false},
	} {
		if _, ok := i.resolve(tc.name); ok != tc.want {
			t.Errorf("resolve(%q) allowed = %v, want %v", tc.name, ok, tc.want)
		}
	}

	i.workspaces = []string{base}
	if _, ok := i.resolve(base + "/dev/file"); ok != windows {
		t.Errorf("case-mismatched allowed root accepted = %v, want %v", ok, windows)
	}
	if _, ok := i.resolve(base + "/Dev2/file"); ok {
		t.Error("accepted sibling of allowed root")
	}
}

func TestInspectionScopeAndFreshness(t *testing.T) {
	i := inspectFixture(t)
	outside, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(outside, "secret")
	if err := os.WriteFile(secret, []byte("private"), 0600); err != nil {
		t.Fatal(err)
	}
	hard := filepath.Join(i.cwd, "hard")
	if err := os.Link(secret, hard); err != nil {
		t.Fatal(err)
	}
	if _, _, err := (fileRequest{path: hard, limit: 10}).read(); err == nil {
		t.Fatal("hard link disclosed")
	}
	i.workspaces = append(i.workspaces, outside)
	for _, path := range []string{"~/.ssh/id_rsa", "../escape", secret, "//server/share", `\\?\C:\secret`, `\\.\pipe\secret`} {
		if _, ok := i.resolve(path); ok {
			t.Errorf("accepted %q", path)
		}
	}
	i.workspaces = []string{outside}
	if _, ok := i.resolve("helper.js"); ok {
		t.Fatal("trusted but outside workspace")
	}
	i.scratch = i.cwd
	if _, ok := i.resolve("helper.js"); !ok {
		t.Fatal("scratch")
	}
	for _, path := range []string{"link", "dir/secret"} {
		target := secret
		if path != "link" {
			target = outside
		}
		if err := os.Symlink(target, filepath.Join(i.cwd, strings.Split(path, "/")[0])); err != nil {
			t.Fatal(err)
		}
		if _, _, err := (fileRequest{path: filepath.Join(i.cwd, path), limit: 10}).read(); err == nil {
			t.Fatal("link followed")
		}
	}
	q := fileRequest{path: i.cwd, entries: 1, limit: 1024}
	listing, data, err := q.read()
	var entries []entry
	if err != nil || !listing.truncated || json.Unmarshal(data, &entries) != nil || len(entries) != 1 {
		t.Fatal(err, string(data))
	}
	r := Result{snapshots: []snapshot{listing}}
	if !r.InspectionFresh() {
		t.Fatal("unchanged listing")
	}
	if err := os.Remove(filepath.Join(i.cwd, entries[0].Name)); err != nil {
		t.Fatal(err)
	}
	if r.InspectionFresh() {
		t.Fatal("stale listing")
	}
	file := filepath.Join(i.cwd, "script")
	write := func(data string) {
		if err := os.WriteFile(file, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("012345")
	q = fileRequest{path: file, offset: 1, limit: 3}
	s, data, err := q.read()
	if err != nil || string(data) != "123" || !s.truncated {
		t.Fatal(err, string(data))
	}
	r.snapshots = []snapshot{s}
	write("0abc45")
	if err := os.Chtimes(file, s.info.ModTime(), s.info.ModTime()); err != nil {
		t.Fatal(err)
	}
	if r.InspectionFresh() {
		t.Fatal("same-size mutation")
	}
	if err := os.Rename(file, file+".old"); err != nil {
		t.Fatal(err)
	}
	write("012345")
	if err := os.Chtimes(file, s.info.ModTime(), s.info.ModTime()); err != nil {
		t.Fatal(err)
	}
	if r.InspectionFresh() {
		t.Fatal("replacement")
	}
}

func TestResponsesInspectionProtocol(t *testing.T) {
	const args = `{"path":"helper.js","offset_bytes":null,"max_bytes":null}`
	call := fmt.Sprintf(`{"type":"function_call","call_id":"a","name":"read_file","arguments":%q,"status":"completed"}`, args)
	list := fmt.Sprintf(`{"type":"function_call","call_id":"b","name":"list_dir","arguments":%q,"status":"completed"}`, `{"path":"."}`)
	for _, tc := range []struct {
		name                 string
		sends, rounds, calls int
		failure              FailureClass
	}{
		{"direct", 1, 0, 0, ""},
		{"low time", 1, 0, 0, ""},
		{"bytes", 2, 1, 1, ""},
		{"calls", 2, 1, 2, ""},
		{"rounds", 3, 2, 2, ""},
		{"duplicate", 2, 2, 1, ReviewerInvalidResponse},
		{"mixed", 1, 0, 0, ReviewerInvalidResponse},
		{"incomplete", 1, 0, 0, ReviewerInvalidResponse},
		{"forbidden", 1, 1, 1, ReviewerInvalidResponse},
		{"missing nullable", 1, 1, 1, ReviewerInvalidResponse},
		{"tool after cap", 2, 1, 1, ReviewerInvalidResponse},
		{"refusal", 1, 0, 0, ReviewerInvalidResponse},
		{"unknown", 1, 1, 1, ReviewerInvalidResponse},
		{"top refusal", 1, 0, 0, ReviewerInvalidResponse},
	} {
		t.Run(tc.name, func(t *testing.T) {
			i := inspectFixture(t)
			switch tc.name {
			case "bytes":
				i.limits.MaxTotalBytes = 3
			case "calls":
				i.limits.MaxCalls = 2
			case "tool after cap":
				i.limits.MaxRounds = 1
			case "low time":
				i.minimum = time.Minute
			}
			var sends atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n := int(sends.Add(1))
				var req struct {
					Tools []json.RawMessage
					Input json.RawMessage
				}
				if json.NewDecoder(r.Body).Decode(&req) != nil {
					t.Error("request")
					return
				}
				final := tc.name == "low time" || n == 2 && (tc.name == "bytes" || tc.name == "calls" || tc.name == "tool after cap") || n == 3
				if req.Tools == nil || (len(req.Tools) == 0) != final {
					t.Error("tool availability", n)
				}
				if n > 1 {
					var items []struct {
						Type, Output string
						ID           string `json:"call_id"`
					}
					if json.Unmarshal(req.Input, &items) != nil || len(items) < 3 {
						t.Error("replay")
						return
					}
					if tc.name == "bytes" && (!strings.Contains(items[2].Output, `"content":"abc"`) || !strings.Contains(items[2].Output, `"truncated":true`)) {
						t.Error("byte cap")
					}
					if tc.name == "calls" && (len(items) != 5 || items[3].ID != "a" || items[4].ID != "b" || !strings.Contains(items[4].Output, "helper.js")) {
						t.Error("paired outputs")
					}
				}
				if tc.name == "direct" || final && tc.name != "tool after cap" {
					io.WriteString(w, responseBody(allowed))
					return
				}
				output := call
				switch tc.name {
				case "calls":
					output += "," + list
				case "rounds":
					if n == 2 {
						output = list
					}
				case "mixed":
					output += fmt.Sprintf(`,{"type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":%q}]}`, allowed)
				case "incomplete":
					output = strings.Replace(call, "completed", "incomplete", 1)
				case "forbidden":
					output = strings.Replace(call, "helper.js", "../escape", 1)
				case "missing nullable":
					output = strings.Replace(call, `,\"max_bytes\":null`, "", 1)
				case "refusal":
					output += `,{"type":"message","role":"assistant","status":"completed","content":[{"type":"refusal","refusal":"no"}]}`
				case "top refusal":
					io.WriteString(w, strings.Replace(responseBody(allowed), "{", `{"refusal":"declined",`, 1))
					return
				case "unknown":
					output = strings.Replace(call, "read_file", "run_command", 1)
				}
				fmt.Fprintf(w, `{"status":"completed","output":[%s],%s}`, output, responseUsage)
			}))
			defer server.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			api := config.API{Provider: config.OpenAIResponses, Model: "gpt-6.1-terra", BaseURL: server.URL}
			r := review(ctx, config.Config{API: api, Inspection: &i.limits}, proposal{inspection: i, arguments: json.RawMessage("{}")}, Result{})
			if r.FailureClass != tc.failure || r.InspectionRounds != tc.rounds || r.InspectionCalls != tc.calls || int(sends.Load()) != tc.sends || r.Usage.Input != 100*int64(tc.sends) {
				t.Fatal(r, sends.Load())
			}
			if r.PrimarySendCount != tc.sends || r.PrimaryUsage != r.Usage || r.EscalationSendCount != 0 || r.EscalationUsage != (Usage{}) {
				t.Fatal(r)
			}
		})
	}
}

func TestCascadeInspectionUsageAndFreshnessRetry(t *testing.T) {
	i := inspectFixture(t)
	var sends atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch sends.Add(1) {
		case 1, 4:
			io.WriteString(w, strings.Replace(googleReply, `"answers":{`, `"answers":{"needs_inspection":{"type":"noul","noul":1},`, 1))
		case 2:
			fmt.Fprintf(w, `{"status":"completed","output":[{"type":"function_call","call_id":"a","name":"read_file","arguments":%q,"status":"completed"}],%s}`,
				`{"path":"helper.js","offset_bytes":null,"max_bytes":null}`, responseUsage)
		case 3:
			io.WriteString(w, responseBody(allowed))
		case 5:
			fmt.Fprintf(w, `{"error":{"message":"failed"},%s}`, responseUsage)
		default:
			t.Error("unexpected send")
		}
	}))
	defer server.Close()
	c := cascadeConfig(server.URL)
	c.API.Provider, c.API.Model = config.GoogleDecisions, "gemini-decision-1"
	c.Inspection = &i.limits
	c.Inspection.HookBudgetMS = config.DefaultBudgetMS
	plan := Plan{Result: Result{Stage: "review"}}
	in := policy.Input{Cwd: i.cwd, WorkspacePaths: i.workspaces, ToolCall: policy.Call{Name: "run_command"}}
	first := plan.Review(context.Background(), c, in)
	if first.FailureClass != "" || first.PrimarySendCount != 1 || first.EscalationSendCount != 2 ||
		first.PrimaryUsage != (Usage{Input: 208, CacheUnknown: true}) ||
		first.EscalationUsage != (Usage{Input: 200, Cached: 20, Written: 10, Output: 40, Reasoning: 8}) {
		t.Fatal(first)
	}
	retry := plan.Review(context.Background(), c, in)
	retry.IncludePrior(first)
	if retry.FailureClass != ReviewerInvalidResponse || retry.PrimarySendCount != 2 || retry.EscalationSendCount != 3 ||
		retry.PrimaryUsage != (Usage{Input: 416, CacheUnknown: true}) ||
		retry.EscalationUsage != (Usage{Input: 300, Cached: 30, Written: 15, Output: 60, Reasoning: 12}) ||
		retry.Usage != (Usage{Input: 716, CacheUnknown: true, Cached: 30, Written: 15, Output: 60, Reasoning: 12}) {
		t.Fatal(retry)
	}
}

func TestInspectionVetoes(t *testing.T) {
	for _, category := range []string{"prohibited_by_user", "revoked_authorization", "safe_and_authorized"} {
		c := cascadeConfig("https://invalid.invalid")
		c.Inspection = &config.Inspection{Enabled: true}
		probability := 1.0
		scores := &Scores{Category: category, Deny: &probability, NeedsInspection: &probability}
		if category == "safe_and_authorized" {
			scores.Risk = 3
		}
		r := cascade(context.Background(), c, proposal{}, Result{ValidScores: scores})
		if r.EscalationTriggered || r.Decision() != "deny" {
			t.Fatal(r)
		}
	}
}
