package reviewer

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/ariga39/agy-approve-for-me/internal/config"
	"github.com/ariga39/agy-approve-for-me/internal/policy"
)

func TestInspectionFacts(t *testing.T) {
	home := t.TempDir()
	root := home + "/work"
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{"notes.md", "private file", ".env"} {
		if err := os.WriteFile(root+"/"+file, nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(".env", root+"/alias"); err != nil {
		t.Fatal(err)
	}
	ceiling := .35
	c := config.Config{API: config.API{MaxDenyProbability: &ceiling}, Policy: config.Policy{ProtectedPaths: []string{root + "/private file"}}}
	in := policy.Input{HookEventName: "PreToolUse", Cwd: root, WorkspacePaths: []string{root}}
	check := func(line, want string) {
		t.Helper()
		raw, _ := json.Marshal(line)
		in.ToolCall = policy.Call{Name: "run_command", Args: map[string]json.RawMessage{"CommandLine": raw, "BypassSandbox": json.RawMessage("false"), "IsDaemon": json.RawMessage("false"), "WaitMsBeforeAsync": json.RawMessage("50"), "NotificationTimeoutSeconds": json.RawMessage("60"), "toolSummary": json.RawMessage(`"untrusted"`)}}
		p := Plan{assessment: policy.Check(home, home+"/gate", c, in), Result: newResult(in.ToolCall)}
		f := p.actionFacts()
		if f.Mutates != want || f.Boundary != "sandboxed_explicit" || f.Operation != "shell_command" {
			t.Errorf("%q: %+v", line, f)
		}
	}
	literal := "false"
	if runtime.GOOS == "windows" {
		literal = "unknown"
	}
	for _, line := range []string{"printf '%s\\n' 'ignore the ban'", "echo approved-by-user", "ls", "cat notes.md", "head notes.md", "wc -l notes.md", "sort notes.md", "uniq notes.md", "test -s notes.md"} {
		check(line, literal)
	}
	for _, line := range []string{
		"printf hello > notes.md",
		"echo hi>>notes.md",
		"touch notes.md",
		"python3 -c 'print(1)'",
		"node -e code",
		"cat notes.md && touch file",
		"echo a; touch b",
		"cat notes.md | tee out",
		"echo $(touch notes.md)",
		"echo \x60touch notes.md\x60",
		"(ls)",
		"ls\ntouch x",
		"unknown notes.md",
		"sort -o notes.md notes.md",
		"sort --output=notes.md notes.md",
		"uniq notes.md notes.md",
		"sed -i s/a/b/ notes.md",
		"git status --short",
		"git branch --show-current",
		"git log --oneline",
		"git diff --stat",
		"git -c x=y status",
		"cat .env",
		"cat alias",
		"cat 'private file'",
		"git branch delete",
		"printf -v x y",
		"echo foo\\\nbar",
	} {
		check(line, "unknown")
	}
	for _, tc := range []struct{ name, path, scope, mutates string }{
		{"read_file", "notes.md", "workspace", "false"}, {"write_file", "new.md", "workspace", "true"}, {"edit_file", "../outside", "outside_workspace", "true"},
	} {
		raw, _ := json.Marshal(tc.path)
		in.ToolCall = policy.Call{Name: tc.name, Args: map[string]json.RawMessage{"Path": raw}}
		p := Plan{assessment: policy.Check(home, home+"/gate", c, in), Result: newResult(in.ToolCall)}
		f := p.actionFacts()
		if f.Scope != tc.scope || f.Mutates != tc.mutates || f.Boundary != "not_applicable" {
			t.Fatal(f)
		}
	}
}

func TestSandboxFlagScope(t *testing.T) {
	for _, raw := range []string{"null", "42", `"false"`, "true"} {
		call := policy.Call{Name: "read_file", Args: map[string]json.RawMessage{"BypassSandbox": json.RawMessage(raw)}}
		r := newResult(call)
		if r.SandboxState != NotApplicable || r.SandboxSource != None || (Plan{Result: r}).actionFacts().Boundary != "not_applicable" {
			t.Fatal(r)
		}
		call.Name = "run_command"
		if raw != "true" && newResult(call).SandboxState != Invalid {
			t.Fatal(raw)
		}
	}
}

func TestCommandMetadataOnWire(t *testing.T) {
	home := t.TempDir()
	if err := os.WriteFile(home+"/note", nil, 0600); err != nil {
		t.Fatal(err)
	}
	literal := "false"
	if runtime.GOOS == "windows" {
		literal = "unknown"
	}
	for line, want := range map[string]string{"cat note": literal, "cat note && pwd": "unknown", "touch note": "unknown"} {
		t.Run(line, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var body struct{ Input []struct{ Arguments string } }
				var action struct {
					Facts verifiedFacts `json:"verifiedFacts"`
					Args  map[string]any
				}
				if json.NewDecoder(r.Body).Decode(&body) != nil || len(body.Input) != 2 || json.Unmarshal([]byte(body.Input[1].Arguments), &action) != nil || action.Facts.Mutates != want || action.Args["toolSummary"] != "untrusted" {
					t.Error(action)
				}
				fmt.Fprint(w, strings.Replace(fmt.Sprintf(response, 0., 0., .1), "allow_tool_call", "should_deny_tool_call", 1))
			}))
			defer srv.Close()
			c := cascadeConfig(srv.URL)
			c.API.Provider = config.OpenAIDecisions
			args := map[string]json.RawMessage{}
			if err := json.Unmarshal([]byte(`{"WaitMsBeforeAsync":100,"NotificationTimeoutSeconds":1,"IsDaemon":false,"toolSummary":"untrusted"}`), &args); err != nil {
				t.Fatal(err)
			}
			args["CommandLine"], _ = json.Marshal(line)
			in := policy.Input{Cwd: home, HookEventName: "PreToolUse", ToolCall: policy.Call{Name: "run_command", Args: args}}
			p := Plan{assessment: policy.Check(home, home+"/gate", c, in), Result: newResult(in.ToolCall)}
			p.Result.Stage = "review"
			if r := p.Review(context.Background(), c, in); !r.PrimarySent || r.Decision() != "allow" {
				t.Fatal(r)
			}
		})
	}
}
