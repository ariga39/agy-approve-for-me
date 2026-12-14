package policy

import (
	"encoding/json"
	"strings"

	"github.com/ariga39/agy-approve-for-me/internal/pathutil"
	"github.com/ariga39/agy-approve-for-me/internal/transcript"
)

type Call struct {
	Name string                     `json:"name"`
	Args map[string]json.RawMessage `json:"args"`
	ID   string                     `json:"id,omitempty"`
}

type Input struct {
	transcript.Session
	HookEventName, Cwd string
	WorkspacePaths     []string
	ToolCall           Call
}

type Result int

const (
	InvalidInput Result = iota
	Allow
	Review
)

func Check(in Input) Result {
	call := in.ToolCall
	if in.HookEventName != "PreToolUse" || !pathutil.WorkspaceAbsolute(in.Cwd) || call.Name == "" {
		return InvalidInput
	}
	switch call.Name {
	case "update_steps", "ask_question":
		return Allow
	case "read_file":
		var path string
		if json.Unmarshal(call.Args["Path"], &path) != nil || strings.TrimSpace(path) == "" {
			return InvalidInput
		}
	case "write_file", "edit_file":
		if call.Args == nil {
			return InvalidInput
		}
	case "run_command":
		var cmd string
		if json.Unmarshal(call.Args["CommandLine"], &cmd) != nil || strings.TrimSpace(cmd) == "" {
			return InvalidInput
		}
	}
	return Review
}
