package reviewer

import "github.com/ariga39/agy-approve-for-me/internal/policy"

type verifiedFacts struct {
	Operation string               `json:"operation"`
	Scope     string               `json:"targetScope"`
	Mutates   string               `json:"mutatesFiles"`
	Boundary  string               `json:"executionBoundary"`
	Grant     policy.BaselineGrant `json:"baselineGrant"`
}

func (p Plan) actionFacts() *verifiedFacts {
	a, r := p.assessment, p.Result
	f := &verifiedFacts{"other_tool", a.TargetScope, "unknown", "not_applicable", a.Grant}
	if f.Scope == "" {
		f.Scope = "unknown"
	}
	if a.Grant == policy.SessionScratch {
		f.Scope = "session_scratch"
	}
	switch r.ToolFamily {
	case ReadFile:
		f.Operation, f.Mutates = "file_read", "false"
	case WriteFile:
		f.Operation, f.Mutates = "file_write", "true"
	case EditFile:
		f.Operation, f.Mutates = "file_edit", "true"
	case RunCommand:
		f.Operation, f.Boundary = "shell_command", "unknown"
		if a.LiteralInspection {
			f.Mutates = "false"
		}
		switch {
		case r.SandboxState == Sandboxed && r.SandboxSource == Explicit:
			f.Boundary = "sandboxed_explicit"
		case r.SandboxState == Sandboxed && r.SandboxSource == HostDefault:
			f.Boundary = "sandboxed_host_default"
		case r.SandboxState == Bypass && r.SandboxSource == Explicit:
			f.Boundary = "unsandboxed_explicit"
		}
	}
	return f
}
