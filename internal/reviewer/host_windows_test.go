package reviewer

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/ariga39/agy-approve-for-me/internal/config"
	"github.com/ariga39/agy-approve-for-me/internal/policy"
	"github.com/ariga39/agy-approve-for-me/internal/transcript"
)

// Field names from agy 1.5.30's HookArgsCommon and PreToolUse schema.
// Paths, identifiers, commands and transcript text are synthetic.
func TestWindowsHost(t *testing.T) {
	home := t.TempDir()
	read := func(name string) []byte {
		data, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			t.Fatal(err)
		}
		quoted, _ := json.Marshal(home)
		return bytes.ReplaceAll(data, []byte(`C:\\Users\\Example`), quoted[1:len(quoted)-1])
	}
	var in policy.Input
	if err := json.Unmarshal(read("windows-hook.json"), &in); err != nil {
		t.Fatal(err)
	}
	brain := filepath.Join(home, ".gemini", "antigravity-cli", "brain")
	if in.TranscriptPath != transcript.Log(brain, in.ConversationID) || len(in.WorkspacePaths) != 1 || in.WorkspacePaths[0] != in.Cwd || in.Cwd != filepath.Join(home, "project") {
		t.Fatal(in)
	}
	if err := os.Mkdir(in.Cwd, 0700); err != nil {
		t.Fatal(err)
	}
	write := func(name string, data []byte) {
		if err := os.MkdirAll(filepath.Dir(name), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	root := transcript.Log(brain, in.RootConversationID)
	write(root, read("windows-transcript.jsonl"))
	write(in.TranscriptPath, read("windows-transcript.jsonl"))
	c := config.Config{Policy: config.Policy{MaxUserHistoryBytes: 1024}}
	prepare := func() Plan { return Prepare(home, filepath.Join(home, "gate.exe"), c, in) }
	omitted := prepare()
	if omitted.Result.Stage != "review" || omitted.Result.SandboxState != Omitted || len(omitted.turns) != 2 || omitted.turns[0].Role != "human-user" || omitted.turns[1].Role != "subagent-task" || omitted.assessment.Grant != policy.NoGrant {
		t.Fatal(omitted.Result)
	}
	settings := filepath.Join(filepath.Dir(brain), "settings.json")
	write(settings, []byte(`{"enableTerminalSandbox":false}`))
	if p := prepare(); p.Result.SandboxState != Omitted || p.Result.SandboxSource != None {
		t.Fatal(p.Result)
	}
	write(settings, []byte(`{"enableTerminalSandbox":true}`))
	enabled := prepare()
	if enabled.Result.SandboxState != Sandboxed || enabled.Result.SandboxSource != HostDefault || enabled.SameEvidence(omitted) {
		t.Fatal(enabled.Result)
	}
	in.ToolCall.Args["BypassSandbox"] = json.RawMessage("true")
	if p := prepare(); p.Result.SandboxState != Bypass || p.Result.SandboxSource != Explicit {
		t.Fatal(p.Result)
	}
	for _, name := range []string{root, in.TranscriptPath} {
		before := prepare()
		if err := os.Rename(name, name+".old"); err != nil {
			t.Fatal(err)
		}
		write(name, read("windows-transcript.jsonl"))
		if before.HistoryPreserved(prepare()) {
			t.Fatal("replacement accepted", name)
		}
	}
}
