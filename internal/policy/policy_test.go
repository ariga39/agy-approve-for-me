package policy

import (
	"encoding/json"
	"testing"
)

func TestCheck(t *testing.T) {
	cwd := t.TempDir()
	in := Input{HookEventName: "PreToolUse", Cwd: cwd, WorkspacePaths: []string{cwd}}
	check := func(name string, args map[string]json.RawMessage, want Result) {
		t.Helper()
		in.ToolCall = Call{Name: name, Args: args}
		if got := Check(in); got != want {
			t.Errorf("%s %v: got %v want %v", name, args, got, want)
		}
	}
	for _, name := range []string{"update_steps", "ask_question"} {
		check(name, nil, Allow)
		check(name, map[string]json.RawMessage{"steps": json.RawMessage(`[]`)}, Allow)
	}
	check("read_file", map[string]json.RawMessage{"Path": json.RawMessage(`"notes.md"`)}, Review)
	check("write_file", map[string]json.RawMessage{"Path": json.RawMessage(`"notes.md"`)}, Review)
	check("edit_file", map[string]json.RawMessage{"Path": json.RawMessage(`"notes.md"`)}, Review)
	check("run_command", map[string]json.RawMessage{"CommandLine": json.RawMessage(`"git status"`)}, Review)
	check("mcp__catalog__lookup", map[string]json.RawMessage{"query": json.RawMessage(`"blue"`)}, Review)
	check("unknown", nil, Review)

	for _, bad := range []struct {
		name string
		args map[string]json.RawMessage
	}{
		{"", nil},
		{"read_file", nil},
		{"read_file", map[string]json.RawMessage{}},
		{"read_file", map[string]json.RawMessage{"Path": json.RawMessage(`null`)}},
		{"read_file", map[string]json.RawMessage{"Path": json.RawMessage(`""`)}},
		{"read_file", map[string]json.RawMessage{"Path": json.RawMessage(`123`)}},
		{"write_file", nil},
		{"edit_file", nil},
		{"run_command", nil},
		{"run_command", map[string]json.RawMessage{"CommandLine": json.RawMessage(`"  "`)}},
		{"run_command", map[string]json.RawMessage{"CommandLine": json.RawMessage(`123`)}},
	} {
		check(bad.name, bad.args, InvalidInput)
	}
	if Check(Input{HookEventName: "PostToolUse", Cwd: cwd, ToolCall: Call{Name: "update_steps"}}) != InvalidInput {
		t.Fatal("accepted non-PreToolUse event")
	}
	if Check(Input{HookEventName: "PreToolUse", Cwd: "relative", ToolCall: Call{Name: "update_steps"}}) != InvalidInput {
		t.Fatal("accepted relative cwd")
	}
}
