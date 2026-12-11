package reviewer

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/ariga39/agy-approve-for-me/internal/config"
	"github.com/ariga39/agy-approve-for-me/internal/policy"
	"github.com/ariga39/agy-approve-for-me/internal/transcript"
)

func TestPromptPrefix(t *testing.T) {
	turns := []transcript.Turn{{Role: "human-user", Text: "Inspect\nthen report"}}
	input := policy.Input{Cwd: "/one", WorkspacePaths: []string{"/two", "/one"}}
	p := config.Policy{ProtectedPaths: []string{"/b", "/a"}}
	prefix := func(id, cmd string) string {
		t.Helper()
		input.ToolCall = policy.Call{ID: id, Name: "run_command", Args: map[string]json.RawMessage{"CommandLine": json.RawMessage(cmd)}}
		body, e := prompt(p, input, turns, "omitted")
		if e != nil {
			t.Fatal(e)
		}
		before, after, ok := strings.Cut(body, "Proposed call:\n")
		if !ok || !strings.HasPrefix(before, rubric+"\n") || !strings.Contains(after, cmd) || strings.Contains(body, id) {
			t.Fatal(body)
		}
		return before
	}
	a := prefix("volatile-one", `"ls"`)
	input.Cwd = "/two"
	input.WorkspacePaths = []string{"/one", "/two"}
	p.ProtectedPaths = []string{"/a", "/b"}
	if b := prefix("volatile-two", `"pwd"`); b != a {
		t.Fatal("per-call changes altered stable prefix")
	}
	turns = append(turns, transcript.Turn{Role: "human-user", Text: "Stop"})
	if b := prefix("volatile-three", `"ls"`); !strings.HasPrefix(b, a) || b == a {
		t.Fatal("history did not append")
	}
}
