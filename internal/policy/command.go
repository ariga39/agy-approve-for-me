package policy

import (
	"encoding/json"
	"path/filepath"
)

const (
	maxShellBytes = 64 << 10
	maxShellNodes = 16384
	maxShellDepth = 96
	maxShellWork  = 65536
	maxShellDirs  = 32
)

func inspectionField(key string, raw json.RawMessage) bool {
	switch key {
	case "CommandLine", "BypassSandbox":
		return true
	case "WaitMsBeforeAsync", "NotificationTimeoutSeconds":
		var n *float64
		return json.Unmarshal(raw, &n) == nil && n != nil
	case "toolSummary":
		var s *string
		return json.Unmarshal(raw, &s) == nil && s != nil
	case "IsDaemon":
		return string(raw) == "false"
	}
	return false
}

func (a *PolicyOutcome) inspect(home string, in Input, brain, canonical string, protected func(string) bool, operands []string) {
	for key, value := range in.ToolCall.Args {
		if !inspectionField(key, value) {
			return
		}
	}
	scope := ""
	for _, operand := range operands {
		raw := absolute(home, in.Cwd, operand)
		resolved, exists := resolve(raw)
		if !exists || protected(filepath.Clean(raw)) || protected(resolved) || isolated(brain, raw, in.ConversationID) || isolated(canonical, resolved, in.ConversationID) {
			return
		}
		a.Targets = append(a.Targets, resolved)
		current := workspaceScope(raw, resolved, in.WorkspacePaths, true)
		if scratchPermission(brain, canonical, in.ConversationID, raw, resolved) {
			current = "session_scratch"
		}
		if scope != "" && scope != current {
			scope = "unknown"
		} else {
			scope = current
		}
	}
	a.TargetScope = scope
	a.LiteralInspection = true
}
