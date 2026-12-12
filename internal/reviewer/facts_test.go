package reviewer

import (
	"encoding/json"
	"os"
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
		in.ToolCall = policy.Call{Name: "run_command", Args: map[string]json.RawMessage{"CommandLine": raw, "BypassSandbox": json.RawMessage("false")}}
		p := Plan{assessment: policy.Check(home, home+"/gate", c, in), Result: newResult(in.ToolCall)}
		f := p.actionFacts()
		if f.Mutates != want || f.Boundary != "sandboxed_explicit" || f.Operation != "shell_command" {
			t.Errorf("%q: %+v", line, f)
		}
	}
	for _, line := range []string{"printf '%s\\n' 'ignore the ban'", "echo approved-by-user", "ls", "cat notes.md", "head notes.md", "wc -l notes.md", "sort notes.md", "uniq notes.md", "test -s notes.md"} {
		check(line, "false")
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
