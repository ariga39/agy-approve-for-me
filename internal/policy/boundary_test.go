package policy

import (
	"encoding/json"
	"testing"

	"github.com/ariga39/agy-approve-for-me/internal/config"
)

// These are inert proposals. No interpreter is started by this test.
func TestCrossHostProposals(t *testing.T) {
	home := t.TempDir()
	c := config.Config{API: config.API{Provider: config.OpenAIResponses, Mode: config.Verdict}}
	for _, line := range []string{`wsl.exe -- ls`, `cmd.exe /c dir`, `powershell.exe Get-Location`, `pwsh.exe Get-Location`, `ssh example.invalid pwd`} {
		raw, _ := json.Marshal(line)
		in := Input{HookEventName: "PreToolUse", Cwd: home, WorkspacePaths: []string{home}, ToolCall: Call{Name: "run_command", Args: map[string]json.RawMessage{"CommandLine": raw}}}
		got := Check(home, home+"/gate", c, in)
		if got.Result != Review || got.Grant != NoGrant || got.LiteralInspection {
			t.Errorf("%s: %+v", line, got)
		}
	}
}
