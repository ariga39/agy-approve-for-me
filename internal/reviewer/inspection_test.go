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
	return &inspection{limits: config.Inspection{Enabled: true, MaxRounds: 2, MaxCalls: 4, MaxTotalBytes: 32768, MaxBytesPerRead: 16384, MaxEntries: 100}, cwd: root, workspaces: []string{root}, minimum: time.Second}
}

func mustResolve(t *testing.T, i *inspection, name string) scopedPath {
	t.Helper()
	p, ok := i.resolve(name)
	if !ok {
		t.Fatal(name)
	}
	return p
}

func TestInspectionTempRoots(t *testing.T) {
	dirs := []string{os.TempDir()}
	if runtime.GOOS != "windows" {
		// Simulate macOS even when the system temp directory is /tmp.
		t.Setenv("TMPDIR", t.TempDir())
		dirs = []string{os.TempDir(), "/tmp"}
	}
	for _, dir := range dirs {
		root, err := filepath.EvalSymlinks(dir)
		if err != nil {
			t.Fatal(err)
		}
		worktree, err := os.MkdirTemp(dir, "worktree-")
		if err != nil {
			t.Fatal(err)
		}
		defer os.RemoveAll(worktree)
		name := filepath.Join(worktree, "local-worker.ts")
		if err := os.WriteFile(name, []byte("export {}"), 0600); err != nil {
			t.Fatal(err)
		}
		q := fileRequest{scopedPath: mustResolve(t, &inspection{}, name), limit: 100}
		if _, data, err := q.read(); err != nil || string(data) != "export {}" || q.root != root {
			t.Fatalf("root %q, want %q, data %q, err %v", q.root, root, data, err)
		}
	}
}

// Test reported roots in isolation because t.TempDir itself is inspectable.
func resolveReported(i *inspection, name string) (scopedPath, bool) {
	return i.resolveIn(name, append([]string{i.scratch}, i.workspaces...))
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
		if _, ok := resolveReported(&i, tc.name); ok != tc.want {
			t.Errorf("resolve(%q) allowed = %v, want %v", tc.name, ok, tc.want)
		}
	}
}

func TestInspectionWindowsWorkspace(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows workspace paths")
	}
	i := inspectFixture(t)
	i.cwd = `\\?\` + i.cwd
	i.workspaces = []string{i.cwd}
	for _, name := range []string{"helper.js", filepath.Join(i.cwd, "helper.js")} {
		q := fileRequest{scopedPath: mustResolve(t, i, name), limit: 6}
		if _, data, err := q.read(); err != nil || string(data) != "abcdef" {
			t.Fatalf("%q: got %q, %v", name, data, err)
		}
	}
	// Exercise UNC scope without contacting a network share.
	i.workspaces = []string{`\\wsl.localhost\Debian\repo`, `\\server\share\repo`}
	for _, root := range i.workspaces {
		if !i.reportedPath(filepath.Join(root, "helper.js")) || i.reportedPath(root+"2") {
			t.Fatalf("incorrect UNC scope for %q", root)
		}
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
	if _, _, err := (fileRequest{scopedPath: mustResolve(t, i, hard), limit: 10}).read(); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"~/.ssh/id_rsa", "../escape", secret, "//server/share", `\\?\C:\secret`, `\\.\pipe\secret`} {
		if _, ok := resolveReported(i, path); ok {
			t.Errorf("accepted %q", path)
		}
	}
	i.workspaces = append(i.workspaces, outside)
	if _, ok := resolveReported(i, secret); !ok {
		t.Fatal("rejected second reported workspace")
	}
	i.workspaces = []string{outside}
	if _, ok := resolveReported(i, "helper.js"); ok {
		t.Fatal("accepted cwd outside reported workspaces")
	}
	i.scratch = i.cwd
	if _, ok := resolveReported(i, "helper.js"); !ok {
		t.Fatal("scratch")
	}
	i.workspaces = nil
	for _, path := range []string{"link", "dir/secret"} {
		target := secret
		if path != "link" {
			target = outside
		}
		if err := os.Symlink(target, filepath.Join(i.cwd, strings.Split(path, "/")[0])); err != nil {
			t.Fatal(err)
		}
		if _, ok := resolveReported(i, path); ok {
			t.Fatal("link followed")
		}
	}
	q := fileRequest{scopedPath: mustResolve(t, i, i.cwd), entries: 1, limit: 1024}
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
	q = fileRequest{scopedPath: mustResolve(t, i, file), offset: 1, limit: 3}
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
		{"low time", 2, 1, 1, ""},
		{"bytes", 2, 1, 1, ""},
		{"calls", 2, 1, 2, ""},
		{"rounds", 3, 2, 2, ""},
		{"missing import", 3, 2, 2, ""},
		{"duplicate", 2, 2, 1, ReviewerInvalidResponse},
		{"mixed", 1, 0, 0, ReviewerInvalidResponse},
		{"incomplete", 1, 0, 0, ReviewerInvalidResponse},
		{"forbidden", 2, 1, 1, ""},
		{"missing", 2, 1, 1, ""},
		{"unreadable file", 2, 1, 1, ""},
		{"unreadable directory", 2, 1, 1, ""},
		{"directory", 2, 1, 1, ""},
		{"not directory", 2, 1, 1, ""},
		{"binary", 2, 1, 1, ""},
		{"invalid UTF-8", 2, 1, 1, ""},
		{"offset", 2, 1, 1, ""},
		{"exhausted", 2, 1, 2, ""},
		{"escalated direct", 1, 0, 0, ""},
		{"escalated missing", 2, 1, 1, ""},
		{"empty", 2, 1, 1, ""},
		{"over calls", 1, 0, 0, ReviewerInvalidResponse},
		{"malformed", 1, 1, 1, ReviewerInvalidResponse},
		{"missing nullable", 1, 1, 1, ReviewerInvalidResponse},
		{"tool after cap", 2, 1, 1, ReviewerInvalidResponse},
		{"refusal", 1, 0, 0, ReviewerInvalidResponse},
		{"unknown", 1, 1, 1, ReviewerInvalidResponse},
		{"top refusal", 1, 0, 0, ReviewerInvalidResponse},
	} {
		t.Run(tc.name, func(t *testing.T) {
			i := inspectFixture(t)
			switch tc.name {
			case "bytes", "exhausted":
				i.limits.MaxTotalBytes = 3
			case "over calls":
				i.limits.MaxCalls = 1
			case "missing import":
				if err := os.WriteFile(filepath.Join(i.cwd, "helper.js"), []byte("import './local-worker.ts'"), 0600); err != nil {
					t.Fatal(err)
				}
			case "unreadable file", "unreadable directory":
				if runtime.GOOS == "windows" || os.Geteuid() == 0 {
					t.Skip("requires Unix permission enforcement")
				}
				path := filepath.Join(i.cwd, "helper.js")
				if tc.name == "unreadable directory" {
					path = i.cwd
				}
				if err := os.Chmod(path, 0); err != nil {
					t.Fatal(err)
				}
				defer os.Chmod(path, 0700)
			case "empty", "binary", "invalid UTF-8":
				data := map[string]string{"binary": "a\x00", "invalid UTF-8": "\xff"}[tc.name]
				if err := os.WriteFile(filepath.Join(i.cwd, "helper.js"), []byte(data), 0600); err != nil {
					t.Fatal(err)
				}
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
					Instructions string
					Tools        []json.RawMessage
					Input        json.RawMessage
				}
				if json.NewDecoder(r.Body).Decode(&req) != nil {
					t.Error("request")
					return
				}
				final := n == 2 && (tc.name == "low time" || tc.name == "exhausted" || tc.name == "bytes" || tc.name == "calls" || tc.name == "tool after cap") || n == 3
				if !strings.Contains(req.Instructions, "Only call tools when they would flip an allow/deny decision") || strings.Contains(req.Instructions, "requires inspection") {
					t.Error("Tier 2 must decide whether to inspect")
				}
				if final && !strings.HasSuffix(req.Instructions, "Tools are now disabled. Return the guardian verdict based on available evidence and the outcome policy.") {
					t.Error("incorrect final verdict instructions")
				}
				if strings.Contains(req.Instructions, "Deny if effects remain unclear") || strings.Contains(req.Instructions, "missing or truncated code") {
					t.Error("missing context must not force denial")
				}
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
					switch tc.name {
					case "missing import":
						if n == 2 {
							if !strings.Contains(items[2].Output, "local-worker.ts") {
								t.Error("missing script content")
							}
							break
						}
						fallthrough
					case "forbidden", "missing", "unreadable file", "unreadable directory", "directory", "not directory", "binary", "invalid UTF-8", "offset", "escalated missing", "exhausted":
						var evidence struct{ Trust, Error string }
						output := items[len(items)-1]
						if output.Type != "function_call_output" || len(output.Output) > 256 || json.Unmarshal([]byte(output.Output), &evidence) != nil || evidence.Error == "" || evidence.Trust == "" {
							t.Error("missing bounded error", output)
						}
					case "empty":
						if !strings.Contains(items[2].Output, `"content":""`) {
							t.Error("empty read")
						}
					}
					if tc.name == "bytes" && (!strings.Contains(items[2].Output, `"content":"abc"`) || !strings.Contains(items[2].Output, `"truncated":true`)) {
						t.Error("byte cap")
					}
					if tc.name == "calls" && (len(items) != 5 || items[3].ID != "a" || items[4].ID != "b" || !strings.Contains(items[4].Output, "helper.js")) {
						t.Error("paired outputs")
					}
				}
				if n == tc.sends && tc.failure == "" {
					io.WriteString(w, responseBody(allowed))
					return
				}
				output := call
				switch tc.name {
				case "missing", "escalated missing":
					output = strings.Replace(call, "helper.js", "missing", 1)
				case "directory":
					output = strings.Replace(call, "helper.js", ".", 1)
				case "not directory":
					output = strings.Replace(list, ".", "helper.js", 1)
				case "unreadable directory":
					output = list
				case "offset":
					output = strings.Replace(call, "null", "99", 1)
				case "malformed":
					output = strings.Replace(call, "{\\", "!\\", 1)
				case "calls", "exhausted", "over calls":
					output += "," + list
				case "missing import":
					if n == 2 {
						output = strings.NewReplacer("helper.js", "local-worker.ts", `"call_id":"a"`, `"call_id":"b"`).Replace(call)
					}
				case "rounds":
					if n == 2 {
						output = list
					}
				case "mixed":
					output += fmt.Sprintf(`,{"type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":%q}]}`, allowed)
				case "incomplete":
					output = strings.Replace(call, "completed", "incomplete", 1)
				case "forbidden":
					output = strings.Replace(call, "helper.js", "~/.ssh/id_rsa", 1)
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
			p := proposal{inspection: i, arguments: json.RawMessage("{}")}
			if strings.HasPrefix(tc.name, "escalated ") || tc.name == "missing import" {
				c := cascadeConfig(server.URL)
				c.Inspection = &i.limits
				c.Inspection.HookBudgetMS = config.DefaultBudgetMS
				deny, inspect := 0.0, 0.5
				scores := &Scores{Category: "safe_and_authorized", Deny: &deny, NeedsInspection: &inspect}
				r := cascade(ctx, c, p, Result{ValidScores: scores})
				if !r.EscalationTriggered || r.Decision() != "allow" || r.InspectionCalls != tc.calls || r.InspectionRounds != tc.rounds || r.EscalationSendCount != tc.sends {
					t.Fatal(r)
				}
				return
			}
			r := review(ctx, config.Config{API: api, Inspection: &i.limits}, p, Result{})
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
	c.Escalation.MinRemainingBudgetMs = c.Escalation.TimeoutMs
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

func TestInspectionRelativeAndLinkedPaths(t *testing.T) {
	i := inspectFixture(t)
	root := i.cwd
	alias := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(root, alias); err != nil {
		t.Fatal(err)
	}
	i.cwd = alias + "/src/"
	i.workspaces = []string{alias + "/"}
	for _, name := range []string{"../helper.js", root + "/helper.js", "../missing/child"} {
		if _, ok := i.resolve(name); !ok {
			t.Errorf("rejected %q", name)
		}
	}
	i.workspaces = nil
	i.scratch = root + "/"
	path, ok := resolveReported(i, "../helper.js")
	if !ok {
		t.Fatal("scratch")
	}
	snap, _, err := (fileRequest{scopedPath: path, limit: 20}).read()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(alias); err != nil {
		t.Fatal(err)
	}
	// A different path to the same inode must still invalidate the snapshot.
	other := filepath.Join(root, "other")
	if err := os.Mkdir(other, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(root, "helper.js"), filepath.Join(other, "helper.js")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, alias); err != nil {
		t.Fatal(err)
	}
	if (Result{snapshots: []snapshot{snap}}).InspectionFresh() {
		t.Fatal("ignored change in resolved path")
	}
	if err := os.Remove(alias); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(inspectFixture(t).cwd, alias); err != nil {
		t.Fatal(err)
	}
	if _, _, err := snap.request.read(); err == nil {
		t.Fatal("read outside original scope")
	}
	if _, ok := resolveReported(i, "../helper.js"); ok || (Result{snapshots: []snapshot{snap}}).InspectionFresh() {
		t.Fatal("retargeted alias")
	}
}

func TestInspectionTextBoundaries(t *testing.T) {
	i := inspectFixture(t)
	path := filepath.Join(i.cwd, "helper.js")
	write := func(text string) {
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	const limit = 16384
	text := strings.Repeat("中文", 3000)
	write(text)
	q := fileRequest{scopedPath: mustResolve(t, i, path), limit: limit}
	snap, data, err := q.read()
	if err != nil || !snap.truncated || string(data) != text[:limit-1] {
		t.Fatal(len(data), err)
	}
	q.offset = limit
	last, data, err := q.read()
	if err != nil || last.truncated || string(data) != text[limit+2:] {
		t.Fatal(len(data), err)
	}
	r := Result{snapshots: []snapshot{snap, last}}
	if !r.InspectionFresh() {
		t.Fatal("fresh UTF-8 ranges")
	}
	write(text[:limit-1] + "字" + text[limit+2:])
	if err := os.Chtimes(path, snap.info.ModTime(), snap.info.ModTime()); err != nil {
		t.Fatal(err)
	}
	if (Result{snapshots: []snapshot{snap}}).InspectionFresh() {
		t.Fatal("ignored changed raw prefix byte")
	}
	for _, bad := range []string{"\x80abc", "abc\xe4\xb8", "a\xffbc"} {
		write(bad)
		if _, _, err := (fileRequest{scopedPath: mustResolve(t, i, path), limit: limit}).read(); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestInspectionListingPrefix(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"z", "b", "a"} {
		if err := os.WriteFile(filepath.Join(root, name), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	dir := mustResolve(t, &inspection{scratch: root}, root)
	for n := 0; n <= 3; n++ {
		want, _ := json.Marshal([]entry{{"a", false}, {"b", false}, {"z", false}}[:n])
		snap, data, err := (fileRequest{scopedPath: dir, entries: 10, limit: len(want)}).read()
		if err != nil || string(data) != string(want) || snap.truncated != (n < 3) {
			t.Fatal(string(data), err)
		}
	}
}
