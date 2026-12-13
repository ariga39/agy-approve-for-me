package policy

import (
	"encoding/json"
	"strings"
)

const maxShellBytes = 64 << 10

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

func (a *PolicyOutcome) inspect(home, cmd string, in Input, brain, canonical string, sensitive func(string, string) bool, reportFacts bool) {
	dir, exists := resolve(in.Cwd)
	a.trackTarget(in.Cwd, dir, sensitive)
	if len(cmd) > maxShellBytes || strings.IndexByte(cmd, 0) >= 0 {
		return
	}
	// A literal pipeline stage can identify a target for freshness without
	// establishing read-only behavior for the whole command.
	operands, single := inspectionOperands(cmd)
	literal := single && reportFacts && exists && !a.SensitiveTarget
	for key, value := range in.ToolCall.Args {
		if !inspectionField(key, value) {
			literal = false
		}
	}
	scope := ""
	for _, operand := range operands {
		raw := absolute(home, in.Cwd, operand)
		resolved, exists := resolve(raw)
		a.trackTarget(raw, resolved, sensitive)
		if !literal || !exists || a.SensitiveTarget {
			literal = false
			continue
		}
		current := workspaceScope(raw, resolved, in.WorkspacePaths, true)
		if inSessionScratch(brain, canonical, in.ConversationID, raw, resolved) {
			current = "session_scratch"
		}
		if scope != "" && scope != current {
			scope = "unknown"
		} else {
			scope = current
		}
	}
	if literal {
		a.TargetScope = scope
		a.LiteralInspection = true
	}
}
