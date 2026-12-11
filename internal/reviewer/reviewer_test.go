package reviewer

import (
	"strings"
	"testing"

	"github.com/ariga39/agy-approve-for-me/internal/config"
	"github.com/ariga39/agy-approve-for-me/internal/transcript"
)

func TestPromptPrefix(t *testing.T) {
	turns := []transcript.Turn{{Role: "human-user", Text: "Inspect\nthen report"}}
	workspaces := []string{"/two", "/one"}
	p := config.Policy{ProtectedPaths: []string{"/b", "/a"}}
	render := func() string {
		t.Helper()
		body, err := sessionInput(p, workspaces, turns)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(body, rubric+"\n") {
			t.Fatal("missing rubric")
		}
		return body
	}
	a := render()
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
